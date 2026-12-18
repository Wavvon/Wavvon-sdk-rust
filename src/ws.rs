//! The background task behind `Client::events`.

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures::{SinkExt, StreamExt};
use serde_json::Value;
use tokio::sync::{mpsc, watch, Notify};
use tokio::time::Instant;
use tokio_tungstenite::tungstenite::{self, Message};

use crate::client::{Client, ConnectionState, SocketState};
use crate::connection_stats::{push_sample, rtt_stats, RttStats};
use crate::error::{Error, Result};
use crate::events::{ClientMessage, Event};
use crate::retry::{classify, Verdict};

const PING_EVERY: Duration = Duration::from_secs(30);
const SILENCE_LIMIT: Duration = Duration::from_secs(90);

/// What the socket task shares with its `EventStream`.
pub(crate) struct Shared {
    pub(crate) socket: watch::Sender<SocketState>,
    pub(crate) wake: Notify,
    stats: Mutex<Stats>,
}

#[derive(Default)]
struct Stats {
    samples: Vec<f64>,
    loss_pct: Option<f32>,
}

impl Shared {
    pub(crate) fn new() -> Self {
        Shared {
            socket: watch::channel(SocketState::Connecting).0,
            wake: Notify::new(),
            stats: Mutex::new(Stats::default()),
        }
    }

    pub(crate) fn rtt(&self) -> RttStats {
        rtt_stats(&self.stats.lock().unwrap_or_else(|e| e.into_inner()).samples)
    }

    pub(crate) fn loss_pct(&self) -> Option<f32> {
        self.stats
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .loss_pct
    }

    fn record_pong(&self, nonce: i64, loss: Option<f32>) {
        let mut st = self.stats.lock().unwrap_or_else(|e| e.into_inner());
        // A pong for a probe sent before a reconnect reads as one large
        // sample and ages out of the window.
        push_sample(&mut st.samples, (now_ms() - nonce) as f64);
        st.loss_pct = loss;
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

enum Ended {
    /// The program dropped the stream.
    Dropped,
    /// The socket went away; connect again.
    Lost,
}

/// A single-use ticket keeps the session token out of URLs, and so out of
/// proxy logs. Only an older hub, without tickets, gets the token: on a hub
/// that offers them a failed ticket request is an error, never the token.
async fn socket_query(client: &Client, token: Option<&str>) -> Result<String> {
    if client.capabilities().has("ws.ticket") {
        let res = client
            .call(|api| async move { api.create_ws_ticket().send().await })
            .await?;
        return Ok(format!("ticket={}", res.into_inner().ticket));
    }
    Ok(format!("token={}", token.unwrap_or_default()))
}

/// The socket URL with its credential, as [`run_loop`] connects with it.
pub(crate) async fn socket_url(client: &Client) -> Result<String> {
    let token = client.token();
    Ok(format!(
        "{}/ws?{}",
        client.base().replacen("http", "ws", 1),
        socket_query(client, token.as_deref()).await?
    ))
}

pub(crate) async fn run(
    client: Client,
    out: mpsc::Sender<Result<Event>>,
    cmds: mpsc::Receiver<Value>,
    last_seq: Arc<AtomicI64>,
    shared: Arc<Shared>,
    ping_every: Option<Duration>,
) {
    run_loop(&client, &out, cmds, &last_seq, &shared, ping_every).await;
    shared.socket.send_replace(SocketState::Closed);
}

async fn run_loop(
    client: &Client,
    out: &mpsc::Sender<Result<Event>>,
    mut cmds: mpsc::Receiver<Value>,
    last_seq: &AtomicI64,
    shared: &Shared,
    ping_every: Option<Duration>,
) {
    let mut attempt = 0u32;
    let mut pending: Option<Value> = None;
    loop {
        let token = client.token();
        let url = match socket_url(client).await {
            Ok(url) => Some(url),
            // No ticket this time (a hub restarting): back off and ask again.
            Err(Error::Transient { .. }) => None,
            Err(e) => {
                client.set_state(ConnectionState::Closed);
                let _ = out.send(Err(e)).await;
                return;
            }
        };
        if let Some(url) = url {
            match tokio_tungstenite::connect_async(url).await {
                Ok((ws, _)) => {
                    client.set_state(ConnectionState::Connected);
                    attempt = 0;
                    match pump(
                        ws,
                        out,
                        &mut cmds,
                        last_seq,
                        &mut pending,
                        shared,
                        ping_every,
                    )
                    .await
                    {
                        Ended::Dropped => return,
                        Ended::Lost => {}
                    }
                }
                Err(tungstenite::Error::Http(resp)) => {
                    let status = resp.status().as_u16();
                    match classify(status) {
                        Verdict::Reauth => {
                            if let Err(e) = client.reauth(token).await {
                                if !matches!(e, Error::Transient { .. }) {
                                    let _ = out.send(Err(e)).await;
                                    return;
                                }
                            }
                        }
                        Verdict::Retry => {}
                        Verdict::Answer => {
                            client.set_state(ConnectionState::Closed);
                            let _ = out
                                .send(Err(Error::Status {
                                    status,
                                    body: "websocket upgrade refused".into(),
                                }))
                                .await;
                            return;
                        }
                    }
                }
                Err(_) => {}
            }
        }
        attempt += 1;
        client.set_state(ConnectionState::Reconnecting { attempt });
        shared.socket.send_replace(SocketState::Reconnecting);
        tokio::select! {
            _ = tokio::time::sleep(client.retry_policy().delay(attempt)) => {}
            _ = shared.wake.notified() => attempt = 0,
            _ = out.closed() => return,
        }
    }
}

async fn pump(
    ws: tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
    out: &mpsc::Sender<Result<Event>>,
    cmds: &mut mpsc::Receiver<Value>,
    last_seq: &AtomicI64,
    pending: &mut Option<Value>,
    shared: &Shared,
    ping_every: Option<Duration>,
) -> Ended {
    let (mut tx, mut rx) = ws.split();
    let resume = last_seq.load(Ordering::Relaxed);
    if resume >= 0
        && send_json(&mut tx, &ClientMessage::Resume { since_seq: resume })
            .await
            .is_err()
    {
        return Ended::Lost;
    }
    let mut last_rx = Instant::now();
    let mut probe = ping_every.map(tokio::time::interval);
    let mut tick = tokio::time::interval(PING_EVERY);
    loop {
        if let Some(msg) = pending.take() {
            if send_json(&mut tx, &msg).await.is_err() {
                *pending = Some(msg);
                return Ended::Lost;
            }
        }
        tokio::select! {
            _ = out.closed() => return Ended::Dropped,
            frame = rx.next() => match frame {
                None | Some(Err(_)) | Some(Ok(Message::Close(_))) => return Ended::Lost,
                Some(Ok(Message::Text(text))) => {
                    last_rx = Instant::now();
                    let event = Event::from_text(text.as_str());
                    if deliver(event, out, last_seq, shared).await.is_err() {
                        return Ended::Dropped;
                    }
                }
                Some(Ok(Message::Binary(bytes))) => {
                    last_rx = Instant::now();
                    if deliver(Event::from_binary(&bytes), out, last_seq, shared).await.is_err() {
                        return Ended::Dropped;
                    }
                }
                Some(Ok(_)) => last_rx = Instant::now(),
            },
            cmd = cmds.recv() => match cmd {
                Some(c) => *pending = Some(c),
                None => return Ended::Dropped,
            },
            _ = async {
                match probe.as_mut() {
                    Some(i) => { i.tick().await; }
                    None => std::future::pending::<()>().await,
                }
            } => {
                if send_json(&mut tx, &ClientMessage::Ping { nonce: now_ms() }).await.is_err() {
                    return Ended::Lost;
                }
            },
            _ = tick.tick() => {
                if last_rx.elapsed() > SILENCE_LIMIT {
                    return Ended::Lost;
                }
                if tx.send(Message::Ping(Vec::new().into())).await.is_err() {
                    return Ended::Lost;
                }
            }
        }
    }
}

async fn deliver(
    event: Event,
    out: &mpsc::Sender<Result<Event>>,
    last_seq: &AtomicI64,
    shared: &Shared,
) -> std::result::Result<(), ()> {
    match &event {
        Event::Hello { .. } => {
            shared.socket.send_replace(SocketState::Open);
        }
        Event::Pong {
            nonce,
            outbound_loss_pct,
        } => shared.record_pong(*nonce, *outbound_loss_pct),
        Event::Hub(h) => {
            // Live events that arrived during a replay are flushed after it
            // and can repeat what the replay already carried.
            if h.seq <= last_seq.load(Ordering::Relaxed) {
                return Ok(());
            }
            last_seq.store(h.seq, Ordering::Relaxed);
        }
        _ => {}
    }
    out.send(Ok(event)).await.map_err(|_| ())
}

async fn send_json<S, T>(tx: &mut S, msg: &T) -> std::result::Result<(), ()>
where
    S: futures::Sink<Message> + Unpin,
    T: serde::Serialize,
{
    let text = serde_json::to_string(msg).map_err(|_| ())?;
    tx.send(Message::text(text)).await.map_err(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hub_event(seq: i64) -> Event {
        Event::from_text(
            &serde_json::json!({
                "type": "hub_event", "seq": seq, "event": "member.joined",
                "hub_url": "h", "at": 1, "payload": {},
            })
            .to_string(),
        )
    }

    #[tokio::test]
    async fn a_hub_event_already_handled_is_dropped_after_a_replay() {
        let (tx, mut rx) = mpsc::channel(16);
        let last = AtomicI64::new(-1);
        let shared = Shared::new();
        // A replay up to 5, then the live frames that raced it: 4 and 5 repeat, 6 is new.
        for seq in [3, 4, 5, 4, 5, 6, 6] {
            deliver(hub_event(seq), &tx, &last, &shared).await.unwrap();
        }
        deliver(
            Event::ReplayComplete {
                replayed: 3,
                live_from_seq: 6,
            },
            &tx,
            &last,
            &shared,
        )
        .await
        .unwrap();
        drop(tx);
        let mut seqs = Vec::new();
        while let Some(Ok(e)) = rx.recv().await {
            match e {
                Event::Hub(h) => seqs.push(h.seq),
                other => assert!(matches!(other, Event::ReplayComplete { .. })),
            }
        }
        assert_eq!(seqs, [3, 4, 5, 6]);
        assert_eq!(last.load(Ordering::Relaxed), 6);
    }

    #[tokio::test]
    async fn a_resume_cursor_drops_what_the_program_already_handled() {
        let (tx, mut rx) = mpsc::channel(4);
        let last = AtomicI64::new(10);
        let shared = Shared::new();
        deliver(hub_event(10), &tx, &last, &shared).await.unwrap();
        deliver(hub_event(11), &tx, &last, &shared).await.unwrap();
        drop(tx);
        let Some(Ok(Event::Hub(h))) = rx.recv().await else {
            panic!("expected seq 11");
        };
        assert_eq!(h.seq, 11);
        assert!(rx.recv().await.is_none());
    }
}

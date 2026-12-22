//! The operations whose body is not JSON (a zip package or a multipart form),
//! which the generated client cannot carry. The body is held in memory, so a
//! 429 is retried and a 401 re-authenticates and resends, as for any write.

use reqwest::Method;
use serde::de::DeserializeOwned;
use serde_json::json;

use crate::client::{encode, Body, Client};
use crate::error::{Error, Result};

/// A file to send in a form.
#[derive(Clone, Debug)]
pub struct FilePart {
    pub filename: String,
    /// Sent as the part's `Content-Type`; the hub reads the magic bytes anyway.
    pub mime: Option<String>,
    pub bytes: Vec<u8>,
}

impl FilePart {
    pub fn new(filename: impl Into<String>, bytes: Vec<u8>) -> Self {
        Self {
            filename: filename.into(),
            mime: None,
            bytes,
        }
    }

    #[must_use]
    pub fn mime(mut self, mime: impl Into<String>) -> Self {
        self.mime = Some(mime.into());
        self
    }
}

const ZIP: &str = "application/zip";

/// Each method answers as `T`: the generated type (`HubTheme`, `HubLanguagePack`,
/// `AttachmentRef`, `Sticker`, `SoundboardClip`) to read the answer, or
/// `serde_json::Value` to relay it as the hub sent it.
impl Client {
    /// `POST /hub/themes`: saves a `.wavvontheme` package as a new theme, not in use.
    pub async fn create_hub_theme<T: DeserializeOwned>(&self, package: &[u8]) -> Result<T> {
        self.send_body(Method::POST, "/hub/themes", raw(ZIP, package))
            .await
    }

    /// `PUT /hub/themes/{id}`: replaces a theme's package (the editor's Publish).
    pub async fn replace_hub_theme<T: DeserializeOwned>(
        &self,
        id: &str,
        package: &[u8],
    ) -> Result<T> {
        let path = format!("/hub/themes/{}", encode(id));
        self.send_body(Method::PUT, &path, raw(ZIP, package)).await
    }

    /// `PUT /hub/languages`: stores a `.wavvonlang` package, replacing one with
    /// the same code.
    pub async fn put_hub_language<T: DeserializeOwned>(&self, package: &[u8]) -> Result<T> {
        self.send_body(Method::PUT, "/hub/languages", raw(ZIP, package))
            .await
    }

    /// `POST /channels/{channel_id}/upload`: one attachment, to claim through
    /// `attachment_ids`. `as_file` keeps an image as it is, as a download.
    pub async fn upload_channel_file<T: DeserializeOwned>(
        &self,
        channel_id: &str,
        file: &FilePart,
        as_file: bool,
    ) -> Result<T> {
        let mut form = Multipart::new().file("file", file)?;
        if as_file {
            form = form.text("as_file", "true");
        }
        let path = format!("/channels/{}/upload", encode(channel_id));
        form.send(self, &path).await
    }

    /// `POST /alliances/{alliance_id}/channels/{channel_id}/attachments`: a file
    /// for a shared channel, sent to this hub, which hands it on to the hub
    /// that owns the channel. Send the answer's `id` in the message's
    /// `attachment_ids`. Advertised by `alliance.attachments`.
    pub async fn upload_alliance_channel_file<T: DeserializeOwned>(
        &self,
        alliance_id: &str,
        channel_id: &str,
        file: &FilePart,
        as_file: bool,
    ) -> Result<T> {
        let mut form = Multipart::new().file("file", file)?;
        if as_file {
            form = form.text("as_file", "true");
        }
        let path = format!(
            "/alliances/{}/channels/{}/attachments",
            encode(alliance_id),
            encode(channel_id)
        );
        form.send(self, &path).await
    }

    /// `POST /stickers/packs/{pack_id}/stickers` with an image file.
    pub async fn add_sticker_to_pack<T: DeserializeOwned>(
        &self,
        pack_id: &str,
        file: &FilePart,
        name: Option<&str>,
    ) -> Result<T> {
        let mut form = Multipart::new();
        if let Some(name) = name {
            form = form.text("name", name);
        }
        let form = form.file("file", file)?;
        let path = format!("/stickers/packs/{}/stickers", encode(pack_id));
        form.send(self, &path).await
    }

    /// `POST /stickers/packs/{pack_id}/stickers` with the hash of a copy this
    /// hub already holds, which then counts as the hub's own.
    pub async fn copy_sticker_to_pack<T: DeserializeOwned>(
        &self,
        pack_id: &str,
        sha256: &str,
    ) -> Result<T> {
        let path = format!("/stickers/packs/{}/stickers", encode(pack_id));
        self.send_body(
            Method::POST,
            &path,
            Body::Json(&json!({ "sha256": sha256 })),
        )
        .await
    }

    /// `POST /soundboard`: a clip, Opus in Ogg, within the hub's limits.
    pub async fn create_soundboard_sound<T: DeserializeOwned>(
        &self,
        name: &str,
        emoji: Option<&str>,
        audio: &FilePart,
    ) -> Result<T> {
        let mut form = Multipart::new().text("name", name);
        if let Some(emoji) = emoji {
            form = form.text("emoji", emoji);
        }
        form.file("audio", audio)?.send(self, "/soundboard").await
    }

    async fn send_body<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Body<'_>,
    ) -> Result<T> {
        let resp = self.execute_body(method, path, body).await?;
        crate::client::ok_or_status(resp)
            .await?
            .json()
            .await
            .map_err(|e| Error::Decode(e.to_string()))
    }
}

fn raw<'a>(content_type: &'a str, bytes: &'a [u8]) -> Body<'a> {
    Body::Raw {
        content_type,
        bytes,
    }
}

/// A `multipart/form-data` body held in memory.
struct Multipart {
    boundary: String,
    body: Vec<u8>,
}

/// A quoted header parameter. The hub keeps what it reads, so a quote is
/// escaped with a backslash, which it undoes, and not as `%22`, which it does not.
fn param(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
}

impl Multipart {
    fn new() -> Self {
        Self {
            boundary: format!("wavvon-{:032x}", rand::random::<u128>()),
            body: Vec::new(),
        }
    }

    fn text(mut self, name: &str, value: &str) -> Self {
        self.open(name, "");
        self.body.extend_from_slice(value.as_bytes());
        self.body.extend_from_slice(b"\r\n");
        self
    }

    fn file(mut self, name: &str, file: &FilePart) -> Result<Self> {
        let mut rest = format!("; filename=\"{}\"", param(&file.filename));
        if let Some(mime) = &file.mime {
            if !mime.contains('/') || mime.contains(['\r', '\n']) {
                return Err(Error::Request(format!("{mime} is not a media type")));
            }
            rest.push_str("\r\nContent-Type: ");
            rest.push_str(mime);
        }
        self.open(name, &rest);
        self.body.extend_from_slice(&file.bytes);
        self.body.extend_from_slice(b"\r\n");
        Ok(self)
    }

    fn open(&mut self, name: &str, rest: &str) {
        self.body.extend_from_slice(
            format!(
                "--{}\r\nContent-Disposition: form-data; name=\"{}\"{rest}\r\n\r\n",
                self.boundary,
                param(name)
            )
            .as_bytes(),
        );
    }

    async fn send<T: DeserializeOwned>(mut self, client: &Client, path: &str) -> Result<T> {
        self.body
            .extend_from_slice(format!("--{}--\r\n", self.boundary).as_bytes());
        let content_type = format!("multipart/form-data; boundary={}", self.boundary);
        client
            .send_body(Method::POST, path, raw(&content_type, &self.body))
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_quote_in_a_filename_is_escaped_the_way_the_hub_reads_it() {
        let form = Multipart::new()
            .file("file", &FilePart::new("a\"b\r\nc.png", vec![1, 2]))
            .unwrap();
        let text = String::from_utf8_lossy(&form.body);
        assert!(text.contains(r#"filename="a\"b%0D%0Ac.png""#), "{text}");
    }

    #[test]
    fn a_mime_that_is_not_one_fails_before_sending() {
        let err = Multipart::new()
            .file(
                "file",
                &FilePart::new("a", vec![]).mime("text/plain\r\nX: y"),
            )
            .err()
            .unwrap();
        assert!(matches!(err, Error::Request(_)));
    }
}

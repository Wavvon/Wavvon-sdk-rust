/// Latency samples kept for the rolling figures: 20 s at a 2 s probe.
pub const RTT_WINDOW: usize = 10;

/// Round-trip figures from the last `ping` probes.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RttStats {
    /// Median round trip in ms, `None` before the first reply.
    pub rtt_ms: Option<f64>,
    /// Mean absolute deviation from the median; `None` until two samples.
    pub jitter_ms: Option<f64>,
    /// How many probes are behind these numbers.
    pub samples: usize,
}

/// Median rather than mean, and mean absolute deviation rather than standard
/// deviation: one stalled probe must not move the headline number.
pub fn rtt_stats(samples_ms: &[f64]) -> RttStats {
    let mut usable: Vec<f64> = samples_ms
        .iter()
        .copied()
        .filter(|n| n.is_finite() && *n >= 0.0)
        .collect();
    if usable.is_empty() {
        return RttStats {
            rtt_ms: None,
            jitter_ms: None,
            samples: 0,
        };
    }
    usable.sort_by(|a, b| a.total_cmp(b));
    let mid = usable.len() / 2;
    let median = if usable.len().is_multiple_of(2) {
        (usable[mid - 1] + usable[mid]) / 2.0
    } else {
        usable[mid]
    };
    let jitter = (usable.len() > 1).then(|| {
        let mad = usable.iter().map(|n| (n - median).abs()).sum::<f64>() / usable.len() as f64;
        (mad * 10.0).round() / 10.0
    });
    RttStats {
        rtt_ms: Some(median.round()),
        jitter_ms: jitter,
        samples: usable.len(),
    }
}

/// Pushes a sample into a fixed-size window, oldest out.
pub fn push_sample(window: &mut Vec<f64>, sample: f64) {
    window.push(sample);
    if window.len() > RTT_WINDOW {
        window.remove(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_has_no_numbers() {
        assert_eq!(rtt_stats(&[]).rtt_ms, None);
    }

    #[test]
    fn median_and_jitter_ignore_one_stall() {
        let s = rtt_stats(&[20.0, 22.0, 21.0, 5000.0, 20.0]);
        assert_eq!(s.rtt_ms, Some(21.0));
        assert_eq!(s.samples, 5);
        assert!(s.jitter_ms.is_some());
        let one = rtt_stats(&[30.4]);
        assert_eq!((one.rtt_ms, one.jitter_ms), (Some(30.0), None));
    }

    #[test]
    fn window_drops_the_oldest() {
        let mut w = Vec::new();
        for i in 0..12 {
            push_sample(&mut w, i as f64);
        }
        assert_eq!(w.len(), RTT_WINDOW);
        assert_eq!(w[0], 2.0);
    }
}

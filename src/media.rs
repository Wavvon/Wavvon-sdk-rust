//! URLs of a hub's public media, for a client that renders them (an
//! `<img src>`, a download link) rather than fetching them through the
//! session: `GET /uploads/{id}`, `GET /stickers/{sha256}` and
//! `GET /hub/landing-image`. Each takes the hub's base URL, with or without a
//! trailing slash, and encodes the path segment.

use crate::client::encode;

fn base(hub_url: &str) -> &str {
    hub_url.trim_end_matches('/')
}

/// `GET /uploads/{id}`: a file uploaded to the hub (an attachment, a banner).
pub fn upload_url(hub_url: &str, id: &str) -> String {
    format!("{}/uploads/{}", base(hub_url), encode(id))
}

/// `GET /stickers/{sha256}`: a sticker image the hub stores.
pub fn sticker_url(hub_url: &str, sha256: &str) -> String {
    format!("{}/stickers/{}", base(hub_url), encode(sha256))
}

/// `GET /hub/landing-image`: the hub's landing banner.
pub fn hub_landing_image_url(hub_url: &str) -> String {
    format!("{}/hub/landing-image", base(hub_url))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_media_url_joins_the_base_and_encodes_its_segment() {
        assert_eq!(
            upload_url("https://h.example/", "a/b c"),
            "https://h.example/uploads/a%2Fb%20c"
        );
        assert_eq!(
            sticker_url("https://h.example", "ab12"),
            "https://h.example/stickers/ab12"
        );
        assert_eq!(
            hub_landing_image_url("https://h.example//"),
            "https://h.example/hub/landing-image"
        );
    }
}

//! Where to sign in for a hub that sits behind a farm.

/// Where to sign in for a hub whose `/info` names a `farm_url`. A genuine farm
/// hosts its hubs under its own origin, so a `farm_url` on any other origin is
/// one a hostile hub chose: signing in there would hand it a token that works
/// on every hub of that farm (Wavvon-server#294). It is ignored and the hub
/// itself is asked.
pub fn farm_auth_url(farm_url: Option<&str>, hub_url: &str) -> String {
    let hub = hub_url.trim_end_matches('/');
    let Some(farm) = farm_url.filter(|f| !f.is_empty()) else {
        return hub.to_string();
    };
    match (reqwest::Url::parse(farm), reqwest::Url::parse(hub)) {
        (Ok(f), Ok(h)) if f.origin().is_tuple() && f.origin() == h.origin() => {
            farm.trim_end_matches('/').to_string()
        }
        _ => hub.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::farm_auth_url;

    #[test]
    fn the_farm_is_used_only_on_the_hubs_own_origin() {
        let hub = "https://farm.example/hub/a";
        assert_eq!(
            farm_auth_url(Some("https://farm.example/"), hub),
            "https://farm.example"
        );
        assert_eq!(
            farm_auth_url(Some("https://FARM.example/hub/a"), hub),
            "https://FARM.example/hub/a"
        );
        assert_eq!(farm_auth_url(Some("https://evil.example"), hub), hub);
        assert_eq!(farm_auth_url(Some("http://farm.example"), hub), hub);
        assert_eq!(farm_auth_url(Some("not a url"), hub), hub);
        assert_eq!(farm_auth_url(None, hub), hub);
        assert_eq!(farm_auth_url(Some(""), hub), hub);
    }
}

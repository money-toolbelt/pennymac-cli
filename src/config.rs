//! Non-secret settings (`~/.config/pmac/config.json`).
//!
//! The portal password, the identity device-trust cookies, and the cached
//! mypennymac session are never here: see [`crate::credentials`].

use pk_cli_config::profile::{Profiles, StoredProfile};
use pk_cli_core::CliError;
use serde::{Deserialize, Serialize};

/// The mypennymac servicing portal (the OAuth *client*, and the JSON API host).
pub const DEFAULT_BASE_URL: &str = "https://mypennymac.pennymac.com";

/// The Pennymac identity provider (the OAuth *authorization server*): the
/// Rails/Devise app that owns the username/password + MFA login.
pub const DEFAULT_IDENTITY_URL: &str = "https://identity.pennymac.com";

/// The portal's public OAuth client id. This is not a secret — it ships in the
/// portal's own front-end URL and identifies the app, not the user — but it is
/// configurable so a portal rotation doesn't require a rebuild.
pub const DEFAULT_CLIENT_ID: &str = "JoD8tKVbCGvsqJQ1-rm7gLA3OrfrO8xwEriXXiDrcw4";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Config {
    /// Override the portal base URL (default [`DEFAULT_BASE_URL`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,

    /// Override the identity provider URL (default [`DEFAULT_IDENTITY_URL`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity_url: Option<String>,

    /// Override the OAuth client id (default [`DEFAULT_CLIENT_ID`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,

    /// The login username from before profiles. It is the one of the profile that
    /// adopted that sign-in, and is kept as that one's, since the release before profiles
    /// reads it with the same password. No other profile reads it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,

    /// Re-authenticate automatically when the portal expires the session,
    /// instead of failing with exit 3. Defaults to on.
    ///
    /// Re-auth reuses the stored password and the device-trust cookies, so it
    /// only works silently on a device that has completed MFA at least once.
    /// Turn it off to require an explicit `auth login`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_login: Option<bool>,

    /// The profiles, one for each portal login. Everything above is shared by all.
    #[serde(default, skip_serializing_if = "Profiles::is_empty")]
    pub profiles: Profiles,
}

/// What the config keeps for one profile.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Settings {
    /// The portal login username, an identity label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
}

impl Config {
    pub fn base_url(&self) -> String {
        self.base_url
            .clone()
            .unwrap_or_else(|| DEFAULT_BASE_URL.to_string())
    }

    pub fn identity_url(&self) -> String {
        self.identity_url
            .clone()
            .unwrap_or_else(|| DEFAULT_IDENTITY_URL.to_string())
    }

    pub fn client_id(&self) -> String {
        self.client_id
            .clone()
            .unwrap_or_else(|| DEFAULT_CLIENT_ID.to_string())
    }

    /// The username `profile` signs in with: its own, or the one from before profiles
    /// where it adopted that sign-in.
    pub fn username(&self, profile: &StoredProfile) -> Result<Option<String>, CliError> {
        let own: Settings = self.profiles.settings(profile.name())?;
        let earlier = || {
            let adopted = profile.legacy_credential().is_some();
            self.username.clone().filter(|_| adopted)
        };
        Ok(own.username.or_else(earlier))
    }

    /// Whether to re-authenticate automatically on session expiry.
    pub fn auto_login(&self) -> bool {
        self.auto_login.unwrap_or(true)
    }
}

/// Config keys settable via `pmac config set <key> <value>`.
pub const KNOWN_KEYS: &[&str] = &[
    "base_url",
    "identity_url",
    "client_id",
    "username",
    "auto_login",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_login_defaults_on_but_is_overridable() {
        assert!(Config::default().auto_login());
        let off = Config {
            auto_login: Some(false),
            ..Default::default()
        };
        assert!(!off.auto_login());
    }

    #[test]
    fn urls_fall_back_to_the_defaults() {
        let c = Config::default();
        assert_eq!(c.base_url(), DEFAULT_BASE_URL);
        assert_eq!(c.identity_url(), DEFAULT_IDENTITY_URL);
        assert_eq!(c.client_id(), DEFAULT_CLIENT_ID);
    }
}

//! Pure-Rust Appliance Authentication, HMAC-SHA256 Sessions & Scoped API Tokens for Malachite OS.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Duration, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiTokenRecord {
    pub id: String,
    pub name: String,
    pub scope: String,
    pub prefix: String,
    pub created_at: DateTime<Utc>,
    #[serde(skip_serializing)]
    pub token_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedApiToken {
    id: String,
    name: String,
    scope: String,
    prefix: String,
    created_at: DateTime<Utc>,
    token_hash: String,
}

impl From<&ApiTokenRecord> for PersistedApiToken {
    fn from(r: &ApiTokenRecord) -> Self {
        Self {
            id: r.id.clone(),
            name: r.name.clone(),
            scope: r.scope.clone(),
            prefix: r.prefix.clone(),
            created_at: r.created_at,
            token_hash: r.token_hash.clone(),
        }
    }
}

impl From<PersistedApiToken> for ApiTokenRecord {
    fn from(p: PersistedApiToken) -> Self {
        Self {
            id: p.id,
            name: p.name,
            scope: p.scope,
            prefix: p.prefix,
            created_at: p.created_at,
            token_hash: p.token_hash,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedAuthState {
    salt: String,
    password_hash: String,
    must_change_password: bool,
    #[serde(default)]
    tokens: Vec<PersistedApiToken>,
    #[serde(default)]
    revoked_jtis: HashMap<String, i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthScope {
    Read,
    Write,
    Admin,
}

impl AuthScope {
    pub fn allows(&self, required: AuthScope) -> bool {
        *self >= required
    }

    pub fn parse(scope: &str) -> Option<Self> {
        match scope.trim().to_ascii_lowercase().as_str() {
            "read" | "read_only" => Some(AuthScope::Read),
            "read_write" | "write" => Some(AuthScope::Write),
            "admin" => Some(AuthScope::Admin),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AuthIdentity {
    pub principal: String,
    pub scope: AuthScope,
    pub is_session: bool,
}

struct RateLimitEntry {
    failures: Vec<i64>,
}

pub struct AuthManager {
    signing_secret: [u8; 32],
    admin_salt: String,
    admin_password_hash: String,
    pub enforce_auth: bool,
    pub tokens: Vec<ApiTokenRecord>,
    must_change_password: bool,
    state_dir: Option<PathBuf>,
    revoked_jtis: HashMap<String, i64>,
    rate_limits: HashMap<String, RateLimitEntry>,
}

impl AuthManager {
    /// In-memory AuthManager (primarily for unit tests / `--dev-sim`).
    pub fn new(enforce_auth: bool) -> Self {
        Self::new_with_state_dir(enforce_auth, None)
    }

    /// Persistent appliance AuthManager backed by `0o600` files in `state_dir`.
    pub fn new_with_state_dir(enforce_auth: bool, state_dir: Option<&Path>) -> Self {
        let signing_secret = if let Some(dir) = state_dir {
            let key_path = dir.join("session.key");
            if let Ok(hex_str) = std::fs::read_to_string(&key_path) {
                if let Ok(bytes) = hex::decode(hex_str.trim()) {
                    if bytes.len() == 32 {
                        let mut s = [0u8; 32];
                        s.copy_from_slice(&bytes);
                        s
                    } else {
                        let s = Self::generate_signing_secret();
                        let _ = std::fs::create_dir_all(dir);
                        let _ = write_private_file(&key_path, hex::encode(s).as_bytes());
                        s
                    }
                } else {
                    let s = Self::generate_signing_secret();
                    let _ = std::fs::create_dir_all(dir);
                    let _ = write_private_file(&key_path, hex::encode(s).as_bytes());
                    s
                }
            } else {
                let s = Self::generate_signing_secret();
                let _ = std::fs::create_dir_all(dir);
                let _ = write_private_file(&key_path, hex::encode(s).as_bytes());
                s
            }
        } else {
            Self::generate_signing_secret()
        };

        let (admin_salt, admin_password_hash, must_change_password, tokens, mut revoked_jtis) =
            if let Some(dir) = state_dir {
                let auth_path = dir.join("admin.auth");
                if let Ok(data) = std::fs::read_to_string(&auth_path) {
                    if let Ok(state) = serde_json::from_str::<PersistedAuthState>(&data) {
                        (
                            state.salt,
                            state.password_hash,
                            state.must_change_password,
                            state.tokens.into_iter().map(ApiTokenRecord::from).collect(),
                            state.revoked_jtis,
                        )
                    } else {
                        Self::bootstrap_credentials(dir)
                    }
                } else {
                    Self::bootstrap_credentials(dir)
                }
            } else {
                let mut salt_bytes = [0u8; 16];
                rand::thread_rng().fill_bytes(&mut salt_bytes);
                let salt = hex::encode(salt_bytes);
                let pw = std::env::var("MALACHITE_ADMIN_PASSWORD")
                    .ok()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "malachite".to_string());
                let hash = stretch_password(&pw, &salt);
                (salt, hash, false, Vec::new(), HashMap::new())
            };
        let now_ts = Utc::now().timestamp();
        revoked_jtis.retain(|_, exp| *exp > now_ts);

        Self {
            signing_secret,
            admin_salt,
            admin_password_hash,
            enforce_auth,
            tokens,
            must_change_password,
            state_dir: state_dir.map(|p| p.to_path_buf()),
            revoked_jtis,
            rate_limits: HashMap::new(),
        }
    }

    fn generate_signing_secret() -> [u8; 32] {
        let mut s = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut s);
        s
    }

    fn bootstrap_credentials(
        dir: &Path,
    ) -> (String, String, bool, Vec<ApiTokenRecord>, HashMap<String, i64>) {
        let mut salt_bytes = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut salt_bytes);
        let salt = hex::encode(salt_bytes);
        let _ = std::fs::create_dir_all(dir);

        // Priority 1: explicit MALACHITE_ADMIN_PASSWORD env var for automated headless deploys
        if let Ok(env_pw) = std::env::var("MALACHITE_ADMIN_PASSWORD") {
            if !env_pw.is_empty() {
                let hash = stretch_password(&env_pw, &salt);
                let state = PersistedAuthState {
                    salt: salt.clone(),
                    password_hash: hash.clone(),
                    must_change_password: false,
                    tokens: Vec::new(),
                    revoked_jtis: HashMap::new(),
                };
                if let Ok(json) = serde_json::to_string_pretty(&state) {
                    let _ = write_private_file(&dir.join("admin.auth"), json.as_bytes());
                }
                return (salt, hash, false, Vec::new(), HashMap::new());
            }
        }

        // Priority 2: USB-provisioned bootstrap-password.seed (persisted then shredded on first boot)
        let seed_path = dir.join("bootstrap-password.seed");
        if let Ok(seed_raw) = std::fs::read_to_string(&seed_path) {
            let seed_pw = seed_raw.trim().to_string();
            if seed_pw.len() >= 12 {
                let hash = stretch_password(&seed_pw, &salt);
                let state = PersistedAuthState {
                    salt: salt.clone(),
                    password_hash: hash.clone(),
                    must_change_password: true,
                    tokens: Vec::new(),
                    revoked_jtis: HashMap::new(),
                };
                if let Ok(json) = serde_json::to_string_pretty(&state) {
                    if write_private_file(&dir.join("admin.auth"), json.as_bytes()).is_ok() {
                        let _ = std::fs::remove_file(&seed_path);
                    }
                }
                tracing::info!("Consumed USB-provisioned bootstrap-password.seed into admin.auth");
                return (salt, hash, true, Vec::new(), HashMap::new());
            }
            let _ = std::fs::remove_file(&seed_path);
        }

        // Priority 3: strong random 20-char bootstrap password persisted once with 0600 permissions
        let mut pw_bytes = [0u8; 10];
        rand::thread_rng().fill_bytes(&mut pw_bytes);
        let bootstrap_pw = hex::encode(pw_bytes); // 20 hex chars (80 bits entropy)
        let hash = stretch_password(&bootstrap_pw, &salt);

        let state = PersistedAuthState {
            salt: salt.clone(),
            password_hash: hash.clone(),
            must_change_password: true,
            tokens: Vec::new(),
            revoked_jtis: HashMap::new(),
        };
        if let Ok(json) = serde_json::to_string_pretty(&state) {
            let _ = write_private_file(&dir.join("admin.auth"), json.as_bytes());
        }
        let pw_file = dir.join("initial-admin-password.txt");
        let _ = write_private_file(&pw_file, format!("{}\n", bootstrap_pw).as_bytes());
        tracing::warn!(
            path = %pw_file.display(),
            "Generated first-boot admin password (mode 0600); rotate after initial login"
        );

        (salt, hash, true, Vec::new(), HashMap::new())
    }

    /// Return a cloned `(salt, hash)` pair so password verification can run outside the state lock.
    pub fn password_material(&self) -> (String, String) {
        (self.admin_salt.clone(), self.admin_password_hash.clone())
    }

    pub fn verify_admin_password(&self, candidate: &str) -> bool {
        verify_password_hash(candidate, &self.admin_salt, &self.admin_password_hash)
    }

    pub fn change_admin_password(&mut self, current: &str, new_pw: &str) -> Result<(), String> {
        if new_pw.len() < 12 {
            return Err("New password must be at least 12 characters".into());
        }
        if !self.verify_admin_password(current) {
            return Err("Current password is incorrect".into());
        }
        let expected_old_hash = self.admin_password_hash.clone();
        let (new_salt, new_hash) = hash_new_password(new_pw);
        self.apply_rotated_password(&expected_old_hash, new_salt, new_hash)
    }

    /// Commit a pre-hashed password rotation after async `spawn_blocking` stretching.
    pub fn apply_rotated_password(
        &mut self,
        expected_old_hash: &str,
        new_salt: String,
        new_hash: String,
    ) -> Result<(), String> {
        if !constant_time_eq(
            expected_old_hash.as_bytes(),
            self.admin_password_hash.as_bytes(),
        ) {
            return Err("Admin password was changed concurrently; retry".into());
        }

        self.admin_salt = new_salt;
        self.admin_password_hash = new_hash;
        self.must_change_password = false;

        // Rotate the session HMAC key and revoke all API tokens so previously issued credentials die.
        self.signing_secret = Self::generate_signing_secret();
        self.tokens.clear();
        if let Some(ref dir) = self.state_dir {
            let _ = write_private_file(&dir.join("session.key"), hex::encode(self.signing_secret).as_bytes());
        }

        if let Some(ref dir) = self.state_dir {
            self.persist_state();
            let _ = std::fs::remove_file(dir.join("initial-admin-password.txt"));
        }
        Ok(())
    }

    pub fn must_change_password(&self) -> bool {
        self.must_change_password
    }

    /// Issue an HMAC-SHA256 signed session token with unique `jti`, valid for 12 hours.
    pub fn issue_session_token(&self, username: &str) -> (String, DateTime<Utc>) {
        let exp = Utc::now() + Duration::hours(12);
        let jti = Uuid::new_v4().to_string();
        let payload = format!("{}:{}:{}", username, exp.timestamp(), jti);
        let sig = self.hmac_hex(payload.as_bytes());
        (
            format!("mlc_sess_{}.{}", hex::encode(payload.as_bytes()), sig),
            exp,
        )
    }

    pub fn verify_session_token(&self, token: &str) -> Option<String> {
        let (user, exp, jti) = self.parse_signed_session(token)?;
        if Utc::now().timestamp() > exp {
            return None;
        }
        if self.revoked_jtis.contains_key(&jti) {
            return None;
        }
        Some(user)
    }

    pub fn revoke_session_token(&mut self, token: &str) -> bool {
        let Some((_user, exp, jti)) = self.parse_signed_session(token) else {
            return false;
        };
        self.revoked_jtis.insert(jti, exp);
        self.prune_revoked_jtis();
        self.persist_state();
        true
    }

    fn parse_signed_session(&self, token: &str) -> Option<(String, i64, String)> {
        let rest = token.strip_prefix("mlc_sess_")?;
        let (payload_hex, sig) = rest.split_once('.')?;
        let payload_bytes = hex::decode(payload_hex).ok()?;
        let expected_sig = self.hmac_hex(&payload_bytes);
        if !constant_time_eq(sig.as_bytes(), expected_sig.as_bytes()) {
            return None;
        }
        let payload = String::from_utf8(payload_bytes).ok()?;
        let mut parts = payload.splitn(3, ':');
        let user = parts.next()?;
        let exp_str = parts.next()?;
        let jti = parts.next()?;
        if user.is_empty() || jti.is_empty() {
            return None;
        }
        let exp: i64 = exp_str.parse().ok()?;
        Some((user.to_string(), exp, jti.to_string()))
    }

    fn prune_revoked_jtis(&mut self) {
        let now = Utc::now().timestamp();
        self.revoked_jtis.retain(|_, exp| *exp > now);
    }

    /// Issue a scoped API key (`mlc_api_...`) for Terraform, Home Assistant, or GitOps automation.
    pub fn create_api_token(&mut self, name: &str, scope: &str) -> (ApiTokenRecord, String) {
        let mut raw = [0u8; 24];
        rand::thread_rng().fill_bytes(&mut raw);
        let plaintext = format!("mlc_api_{}", hex::encode(raw));
        let prefix = plaintext[..16].to_string();
        let token_hash = sha256_hex(plaintext.as_bytes());

        let record = ApiTokenRecord {
            id: format!("tok-{}", &Uuid::new_v4().to_string()[..8]),
            name: name.to_string(),
            scope: scope.to_string(),
            prefix,
            created_at: Utc::now(),
            token_hash,
        };
        self.tokens.insert(0, record.clone());
        self.persist_state();
        (record, plaintext)
    }

    pub fn verify_api_token(&self, candidate: &str) -> Option<&ApiTokenRecord> {
        let hash = sha256_hex(candidate.as_bytes());
        self.tokens
            .iter()
            .find(|t| constant_time_eq(t.token_hash.as_bytes(), hash.as_bytes()))
    }

    pub fn revoke_api_token(&mut self, id: &str) -> bool {
        let before = self.tokens.len();
        self.tokens.retain(|t| t.id != id);
        if self.tokens.len() < before {
            self.persist_state();
            return true;
        }
        false
    }

    /// Authenticate a Bearer session token or scoped API token.
    pub fn authenticate_bearer(&self, token: &str) -> Option<AuthIdentity> {
        let tok = token.trim();
        if let Some(user) = self.verify_session_token(tok) {
            return Some(AuthIdentity {
                principal: user,
                scope: AuthScope::Admin,
                is_session: true,
            });
        }
        if let Some(record) = self.verify_api_token(tok) {
            let scope = AuthScope::parse(&record.scope)?;
            return Some(AuthIdentity {
                principal: record.name.clone(),
                scope,
                is_session: false,
            });
        }
        None
    }

    pub fn check_rate_limit(&mut self, key: &str) -> Result<(), i64> {
        let now = Utc::now().timestamp();
        let window_start = now - 300;
        if self.rate_limits.len() > 512 {
            self.rate_limits.retain(|_, v| {
                v.failures.retain(|&t| t > window_start);
                !v.failures.is_empty()
            });
        }
        let entry = self
            .rate_limits
            .entry(key.to_string())
            .or_insert_with(|| RateLimitEntry {
                failures: Vec::new(),
            });
        entry.failures.retain(|&t| t > window_start);
        if entry.failures.len() >= 5 {
            let oldest = *entry.failures.first().unwrap();
            let retry_after = oldest + 300 - now;
            Err(retry_after.max(1))
        } else {
            Ok(())
        }
    }

    pub fn record_login_failure(&mut self, key: &str) {
        let now = Utc::now().timestamp();
        let window_start = now - 300;
        let entry = self
            .rate_limits
            .entry(key.to_string())
            .or_insert_with(|| RateLimitEntry {
                failures: Vec::new(),
            });
        entry.failures.retain(|&t| t > window_start);
        entry.failures.push(now);
    }

    pub fn clear_login_failures(&mut self, key: &str) {
        self.rate_limits.remove(key);
    }

    fn persist_state(&self) {
        if let Some(ref dir) = self.state_dir {
            let now_ts = Utc::now().timestamp();
            let active_revocations: HashMap<String, i64> = self
                .revoked_jtis
                .iter()
                .filter(|(_, exp)| **exp > now_ts)
                .map(|(k, v)| (k.clone(), *v))
                .collect();
            let state = PersistedAuthState {
                salt: self.admin_salt.clone(),
                password_hash: self.admin_password_hash.clone(),
                must_change_password: self.must_change_password,
                tokens: self.tokens.iter().map(PersistedApiToken::from).collect(),
                revoked_jtis: active_revocations,
            };
            if let Ok(json) = serde_json::to_string_pretty(&state) {
                let _ = write_private_file(&dir.join("admin.auth"), json.as_bytes());
            }
        }
    }

    fn hmac_hex(&self, msg: &[u8]) -> String {
        let mut ipad = [0x36u8; 64];
        let mut opad = [0x5cu8; 64];
        for (i, &b) in self.signing_secret.iter().enumerate() {
            ipad[i] ^= b;
            opad[i] ^= b;
        }
        let mut inner = Sha256::new();
        inner.update(ipad);
        inner.update(msg);
        let inner_hash = inner.finalize();

        let mut outer = Sha256::new();
        outer.update(opad);
        outer.update(inner_hash);
        hex::encode(outer.finalize())
    }
}

fn write_private_file(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    f.write_all(data)?;
    Ok(())
}

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

/// Verify a password against `(salt, expected_hash)` outside any state lock.
pub fn verify_password_hash(candidate: &str, salt: &str, expected_hash: &str) -> bool {
    let computed = stretch_password(candidate, salt);
    constant_time_eq(computed.as_bytes(), expected_hash.as_bytes())
}

/// Generate a fresh random salt and 20,000-round stretched password hash.
pub fn hash_new_password(password: &str) -> (String, String) {
    let mut salt_bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt_bytes);
    let salt = hex::encode(salt_bytes);
    let hash = stretch_password(password, &salt);
    (salt, hash)
}

fn stretch_password(password: &str, salt: &str) -> String {
    let mut buf = format!("{}:{}", salt, password).into_bytes();
    for _ in 0..20_000 {
        let mut h = Sha256::new();
        h.update(&buf);
        buf = h.finalize().to_vec();
    }
    hex::encode(buf)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_password_and_signed_session_tokens() {
        let mut auth = AuthManager::new(true);
        assert!(auth.verify_admin_password("malachite"));
        assert!(!auth.verify_admin_password("wrong-password"));

        let (tok, _) = auth.issue_session_token("admin");
        assert_eq!(auth.verify_session_token(&tok).as_deref(), Some("admin"));

        // Tampered token must be rejected
        let flipped = if tok.ends_with('0') { '1' } else { '0' };
        let tampered = format!("{}{}", &tok[..tok.len() - 1], flipped);
        assert!(auth.verify_session_token(&tampered).is_none());

        let (rec, plain) = auth.create_api_token("gitops-ci", "read_write");
        assert!(plain.starts_with("mlc_api_"));
        assert_eq!(
            auth.verify_api_token(&plain).map(|r| r.id.as_str()),
            Some(rec.id.as_str())
        );
        assert!(auth.verify_api_token("mlc_api_invalid").is_none());
        assert!(auth.revoke_api_token(&rec.id));
    }

    #[test]
    fn session_token_revocation() {
        let mut auth = AuthManager::new(true);
        let (tok, _) = auth.issue_session_token("admin");
        assert!(auth.verify_session_token(&tok).is_some());
        assert!(auth.revoke_session_token(&tok));
        assert!(auth.verify_session_token(&tok).is_none());
        assert!(!auth.revoke_session_token("mlc_sess_invalid.sig"));
    }

    #[test]
    fn scope_enforcement_and_bearer_auth() {
        assert!(AuthScope::Admin.allows(AuthScope::Read));
        assert!(AuthScope::Admin.allows(AuthScope::Write));
        assert!(AuthScope::Admin.allows(AuthScope::Admin));
        assert!(AuthScope::Write.allows(AuthScope::Read));
        assert!(AuthScope::Write.allows(AuthScope::Write));
        assert!(!AuthScope::Write.allows(AuthScope::Admin));
        assert!(AuthScope::Read.allows(AuthScope::Read));
        assert!(!AuthScope::Read.allows(AuthScope::Write));

        let mut auth = AuthManager::new(true);
        let (sess, _) = auth.issue_session_token("admin");
        let id = auth.authenticate_bearer(&sess).unwrap();
        assert_eq!(id.scope, AuthScope::Admin);
        assert!(id.is_session);

        let (_, ro_tok) = auth.create_api_token("ha", "read_only");
        assert_eq!(auth.authenticate_bearer(&ro_tok).unwrap().scope, AuthScope::Read);

        let (_, rw_tok) = auth.create_api_token("tf", "read_write");
        assert_eq!(auth.authenticate_bearer(&rw_tok).unwrap().scope, AuthScope::Write);

        let (_, admin_tok) = auth.create_api_token("root", "admin");
        assert_eq!(auth.authenticate_bearer(&admin_tok).unwrap().scope, AuthScope::Admin);

        let (_, bad_tok) = auth.create_api_token("weird", "superuser");
        assert!(auth.authenticate_bearer(&bad_tok).is_none());
    }

    #[test]
    fn rate_limiter_locks_out_after_5_failures() {
        let mut auth = AuthManager::new(true);
        for _ in 0..5 {
            auth.record_login_failure("192.168.1.99");
        }
        assert!(auth.check_rate_limit("192.168.1.99").is_err());
        auth.clear_login_failures("192.168.1.99");
        assert!(auth.check_rate_limit("192.168.1.99").is_ok());
    }

    #[test]
    fn state_dir_bootstrap_and_rotation() {
        let dir = std::env::temp_dir().join(format!("mlc-auth-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        let mut auth = AuthManager::new_with_state_dir(true, Some(&dir));
        assert!(auth.must_change_password());
        assert!(dir.join("session.key").exists());
        assert!(dir.join("admin.auth").exists());
        assert!(dir.join("initial-admin-password.txt").exists());
        assert!(!auth.verify_admin_password("malachite"));

        let pw = std::fs::read_to_string(dir.join("initial-admin-password.txt"))
            .unwrap()
            .trim()
            .to_string();
        assert_eq!(pw.len(), 20);
        assert!(auth.verify_admin_password(&pw));

        // Issue a session and API token BEFORE password rotation -> rotation must invalidate both
        let (tok_pre_rotate, _) = auth.issue_session_token("admin");
        let (_, api_pre_rotate) = auth.create_api_token("pre-rotate-ci", "admin");
        assert_eq!(auth.verify_session_token(&tok_pre_rotate).as_deref(), Some("admin"));
        assert!(auth.authenticate_bearer(&api_pre_rotate).is_some());

        // Short password rejected
        assert!(auth.change_admin_password(&pw, "short").is_err());
        // Valid rotation removes initial-admin-password.txt, rotates session.key, revokes API tokens, and persists across restart
        auth.change_admin_password(&pw, "MalachiteSecurePass!2026").unwrap();
        assert!(!dir.join("initial-admin-password.txt").exists());
        assert!(!auth.must_change_password());
        assert!(
            auth.verify_session_token(&tok_pre_rotate).is_none(),
            "sessions issued before password rotation must be invalidated"
        );
        assert!(
            auth.authenticate_bearer(&api_pre_rotate).is_none(),
            "API tokens issued before password rotation must be invalidated"
        );

        // Mint an API token AND revoke a session token, then reload from disk
        let (_, api_plain) = auth.create_api_token("home-assistant", "read_only");
        let (tok_active, _) = auth.issue_session_token("admin");
        let (tok_revoked, _) = auth.issue_session_token("admin");
        assert!(auth.revoke_session_token(&tok_revoked));

        let auth2 = AuthManager::new_with_state_dir(true, Some(&dir));
        assert!(auth2.verify_admin_password("MalachiteSecurePass!2026"));
        assert!(!auth2.must_change_password());
        // Persisted session.key verifies active token, keeps revoked jti revoked, and retains API tokens!
        assert_eq!(auth2.verify_session_token(&tok_active).as_deref(), Some("admin"));
        assert!(auth2.verify_session_token(&tok_revoked).is_none());
        assert_eq!(auth2.authenticate_bearer(&api_plain).unwrap().scope, AuthScope::Read);

        // USB-provisioned bootstrap-password.seed is consumed & deleted immediately
        let seed_dir = std::env::temp_dir().join(format!("mlc-auth-seed-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&seed_dir).unwrap();
        std::fs::write(seed_dir.join("bootstrap-password.seed"), "usb-prov-unique-pass-9876\n").unwrap();
        let seeded = AuthManager::new_with_state_dir(true, Some(&seed_dir));
        assert!(seeded.must_change_password());
        assert!(!seed_dir.join("bootstrap-password.seed").exists());
        assert!(!seed_dir.join("initial-admin-password.txt").exists());
        assert!(seeded.verify_admin_password("usb-prov-unique-pass-9876"));

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&seed_dir);
    }
}

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use hkdf::Hkdf;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use zeroize::{Zeroize, Zeroizing};

uniffi::setup_scaffolding!("upspa_core_ffi");

const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGIT: &str = "0123456789";
const DEFAULT_SPECIALS: &str = "!@#$%^&*";
const MAX_ATTEMPTS: u32 = 128;
const DEFAULT_PASSWORD_LENGTH: u32 = 20;

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum FfiError {
    #[error("Password policy is impossible: {msg}")]
    PolicyImpossible { msg: String },
    #[error("Could not encode a password that satisfies the site policy. Adjust the policy and try again.")]
    MaxAttemptsExceeded,
    #[error("Internal error: {msg}")]
    InternalError { msg: String },
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, uniffi::Record)]
#[serde(rename_all = "camelCase")]
pub struct PasswordPolicyInput {
    #[serde(alias = "min_length")]
    pub min_length: Option<u32>,
    #[serde(alias = "max_length")]
    pub max_length: Option<u32>,
    #[serde(alias = "require_lowercase")]
    pub require_lowercase: Option<bool>,
    #[serde(alias = "require_uppercase")]
    pub require_uppercase: Option<bool>,
    #[serde(alias = "require_digit")]
    pub require_digit: Option<bool>,
    #[serde(alias = "require_special")]
    pub require_special: Option<bool>,
    #[serde(alias = "allowed_specials")]
    pub allowed_specials: Option<String>,
    #[serde(alias = "disallowed_chars")]
    pub disallowed_chars: Option<String>,
    pub pattern: Option<String>,
    pub source: Option<Vec<String>>,
    #[serde(alias = "raw_text")]
    pub raw_text: Option<String>,
    #[serde(alias = "forbidden_substrings")]
    pub forbidden_substrings: Option<Vec<String>>,

    #[serde(alias = "min_len")]
    pub min_len: Option<u32>,
    #[serde(alias = "max_len")]
    pub max_len: Option<u32>,
    #[serde(alias = "require_upper")]
    pub require_upper: Option<bool>,
    #[serde(alias = "require_lower")]
    pub require_lower: Option<bool>,
    #[serde(alias = "require_symbol")]
    pub require_symbol: Option<bool>,
    #[serde(alias = "allowed_symbols")]
    pub allowed_symbols: Option<String>,
    #[serde(alias = "forbid_whitespace")]
    pub forbid_whitespace: Option<bool>,
}

#[derive(Clone, Debug, Serialize, Deserialize, uniffi::Record)]
#[serde(rename_all = "camelCase")]
pub struct DeterministicPasswordParams {
    pub vinfo: String,
    pub origin: String,
    pub uid: String,
    pub suid: String,
    pub counter: u32,
    pub policy: PasswordPolicyInput,
}

#[derive(Clone, Debug, Serialize, Deserialize, uniffi::Record)]
#[serde(rename_all = "camelCase")]
pub struct DeterministicPasswordMetadata {
    pub version: u32,
    pub algorithm: String,
    pub origin: String,
    pub uid: String,
    pub suid: String,
    pub counter: u32,
    #[serde(alias = "policy_hash")]
    pub policy_hash: String,
    pub attempt: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize, uniffi::Record)]
#[serde(rename_all = "camelCase")]
pub struct EncodedPasswordResult {
    pub password: String,
    pub counter: u32,
    pub attempt: u32,
    pub metadata: DeterministicPasswordMetadata,
}

#[derive(Clone, Debug, Serialize, Deserialize, uniffi::Record)]
pub struct ToprfBeginResult {
    pub r_b64: String,
    pub blinded_b64: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CanonicalPolicySchema {
    version: u32,
    min_length: u32,
    max_length: u32,
    require_lowercase: bool,
    require_uppercase: bool,
    require_digit: bool,
    require_special: bool,
    allowed_specials: String,
    disallowed_chars: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pattern: Option<String>,
    source: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    raw_text: Option<String>,
    forbidden_substrings: Vec<String>,
}

#[derive(Serialize)]
struct SaltPayload<'a> {
    origin: &'a str,
    uid: &'a str,
    suid: &'a str,
    counter: u32,
    attempt: u32,
    policy: &'a str,
}

fn unique_chars(input: &str) -> String {
    let mut seen = HashSet::new();
    let mut out = String::new();
    for ch in input.chars() {
        if seen.insert(ch) {
            out.push(ch);
        }
    }
    out
}

fn remove_chars(input: &str, disallowed: &str) -> String {
    if disallowed.is_empty() {
        return input.to_string();
    }
    let dis_set: HashSet<char> = disallowed.chars().collect();
    input.chars().filter(|ch| !dis_set.contains(ch)).collect()
}

fn unique_sources(sources: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for s in sources {
        if !s.is_empty() && seen.insert(s.clone()) {
            out.push(s.clone());
        }
    }
    if out.is_empty() {
        vec!["manual".to_string()]
    } else {
        out
    }
}

fn normalize_policy(input: &PasswordPolicyInput) -> Result<CanonicalPolicySchema, FfiError> {
    let min_from_input = input.min_length.or(input.min_len);
    let max_from_input = input.max_length.or(input.max_len);

    let min_length = min_from_input.unwrap_or(DEFAULT_PASSWORD_LENGTH).max(1);
    let requested_max = max_from_input.unwrap_or(32).max(1);
    let max_length = requested_max.min(128).max(min_length);

    let mut dis = input.disallowed_chars.clone().unwrap_or_default();
    if input.forbid_whitespace.unwrap_or(false) {
        dis.push_str(" \t\r\n");
    }
    let disallowed_chars = unique_chars(&dis);

    let initial_specials = input
        .allowed_specials
        .as_deref()
        .or(input.allowed_symbols.as_deref())
        .unwrap_or(DEFAULT_SPECIALS);
    let mut allowed_specials = remove_chars(&unique_chars(initial_specials), &disallowed_chars);

    let require_special = input
        .require_special
        .or(input.require_symbol)
        .unwrap_or(true);

    if require_special && allowed_specials.is_empty() {
        allowed_specials = remove_chars(DEFAULT_SPECIALS, &disallowed_chars);
    }
    if require_special && allowed_specials.is_empty() {
        return Err(FfiError::PolicyImpossible {
            msg: "no allowed special characters remain.".to_string(),
        });
    }

    let source = if let Some(ref s) = input.source {
        if !s.is_empty() {
            unique_sources(s)
        } else {
            unique_sources(&[
                "default".to_string(),
                if input.raw_text.is_some() {
                    "visible-text".to_string()
                } else {
                    String::new()
                },
            ])
        }
    } else {
        let mut base = vec!["default".to_string()];
        if input.raw_text.is_some() {
            base.push("visible-text".to_string());
        }
        unique_sources(&base)
    };

    let require_lowercase = input
        .require_lowercase
        .or(input.require_lower)
        .unwrap_or(true);
    let require_uppercase = input
        .require_uppercase
        .or(input.require_upper)
        .unwrap_or(true);
    let require_digit = input.require_digit.unwrap_or(true);

    let forbidden_substrings: Vec<String> = input
        .forbidden_substrings
        .clone()
        .unwrap_or_default()
        .into_iter()
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    let pattern = input.pattern.as_ref().filter(|s| !s.is_empty()).cloned();

    Ok(CanonicalPolicySchema {
        version: 1,
        min_length,
        max_length,
        require_lowercase,
        require_uppercase,
        require_digit,
        require_special,
        allowed_specials,
        disallowed_chars,
        pattern,
        source,
        raw_text: input.raw_text.clone(),
        forbidden_substrings,
    })
}

fn canonical_policy_json(input: &PasswordPolicyInput) -> Result<String, FfiError> {
    let mut normalized = normalize_policy(input)?;
    normalized.source.sort();
    normalized.forbidden_substrings.sort();

    serde_json::to_string(&normalized).map_err(|e| FfiError::InternalError { msg: e.to_string() })
}

#[uniffi::export]
pub fn password_policy_hash(policy: PasswordPolicyInput) -> Result<String, FfiError> {
    let canonical_json = canonical_policy_json(&policy)?;
    let mut hasher = Sha256::new();
    hasher.update(canonical_json.as_bytes());
    let digest = hasher.finalize();
    Ok(URL_SAFE_NO_PAD.encode(digest))
}

fn required_charsets(policy: &CanonicalPolicySchema) -> Result<Vec<String>, FfiError> {
    let mut charsets = Vec::new();
    if policy.require_lowercase {
        charsets.push(remove_chars(LOWER, &policy.disallowed_chars));
    }
    if policy.require_uppercase {
        charsets.push(remove_chars(UPPER, &policy.disallowed_chars));
    }
    if policy.require_digit {
        charsets.push(remove_chars(DIGIT, &policy.disallowed_chars));
    }
    if policy.require_special {
        charsets.push(remove_chars(
            &policy.allowed_specials,
            &policy.disallowed_chars,
        ));
    }

    if charsets.iter().any(|c| c.is_empty()) {
        return Err(FfiError::PolicyImpossible {
            msg: "a required character class is fully disallowed.".to_string(),
        });
    }
    Ok(charsets)
}

fn allowed_pool(policy: &CanonicalPolicySchema) -> String {
    let combined = format!("{}{}{}{}", LOWER, UPPER, DIGIT, policy.allowed_specials);
    unique_chars(&remove_chars(&combined, &policy.disallowed_chars))
}

fn pick_char(charset: &str, byte: u8) -> Result<char, FfiError> {
    let chars: Vec<char> = charset.chars().collect();
    if chars.is_empty() {
        return Err(FfiError::PolicyImpossible {
            msg: "empty character set.".to_string(),
        });
    }
    let idx = (byte as usize) % chars.len();
    Ok(chars[idx])
}

fn build_candidate(chars: Vec<char>, shuffle_bytes: &[u8]) -> String {
    let mut out = chars;
    for i in (1..out.len()).rev() {
        let j = (shuffle_bytes[i] as usize) % (i + 1);
        out.swap(i, j);
    }
    out.into_iter().collect()
}

fn choose_length(policy: &CanonicalPolicySchema, required_count: usize) -> usize {
    let desired = (policy.min_length as usize)
        .max(DEFAULT_PASSWORD_LENGTH as usize)
        .max(required_count);
    (policy.max_length as usize).min(desired)
}

fn matches_pattern(password: &str, pattern: Option<&str>) -> bool {
    match pattern {
        Some(pat) => match Regex::new(pat) {
            Ok(re) => re.is_match(password),
            Err(_) => true,
        },
        None => true,
    }
}

fn password_satisfies_policy(password: &str, policy: &CanonicalPolicySchema, uid: &str) -> bool {
    let len = password.chars().count() as u32;
    if len < policy.min_length || len > policy.max_length {
        return false;
    }
    if policy.require_uppercase && !password.chars().any(|c| c.is_ascii_uppercase()) {
        return false;
    }
    if policy.require_lowercase && !password.chars().any(|c| c.is_ascii_lowercase()) {
        return false;
    }
    if policy.require_digit && !password.chars().any(|c| c.is_ascii_digit()) {
        return false;
    }
    if policy.require_special
        && !password
            .chars()
            .any(|c| policy.allowed_specials.contains(c))
    {
        return false;
    }
    if password
        .chars()
        .any(|c| policy.disallowed_chars.contains(c))
    {
        return false;
    }
    if !matches_pattern(password, policy.pattern.as_deref()) {
        return false;
    }

    let lower_pwd = password.to_lowercase();
    for forbidden in &policy.forbidden_substrings {
        if !forbidden.is_empty() && lower_pwd.contains(forbidden) {
            return false;
        }
    }

    let clean_uid = uid.trim().to_lowercase();
    if !clean_uid.is_empty() && lower_pwd.contains(&clean_uid) {
        return false;
    }

    true
}

fn derive_hkdf_bytes(
    vinfo_secret: &[u8],
    params: &DeterministicPasswordParams,
    canonical_policy_str: &str,
    attempt: u32,
    length: usize,
) -> Result<Zeroizing<Vec<u8>>, FfiError> {
    let salt_struct = SaltPayload {
        origin: &params.origin,
        uid: &params.uid,
        suid: &params.suid,
        counter: params.counter,
        attempt,
        policy: canonical_policy_str,
    };
    let salt_json = serde_json::to_string(&salt_struct)
        .map_err(|e| FfiError::InternalError { msg: e.to_string() })?;

    let hk = Hkdf::<Sha256>::new(Some(salt_json.as_bytes()), vinfo_secret);
    let mut okm = Zeroizing::new(vec![0u8; length]);
    hk.expand(b"upspa-password-encoder-v1", &mut okm)
        .map_err(|e| FfiError::InternalError { msg: e.to_string() })?;

    Ok(okm)
}

#[uniffi::export]
pub fn encode_password_deterministically(
    params: DeterministicPasswordParams,
) -> Result<EncodedPasswordResult, FfiError> {
    let mut vinfo_bytes = Zeroizing::new(params.vinfo.as_bytes().to_vec());
    let canonical_policy_str = canonical_policy_json(&params.policy)?;
    let policy_hash_val = {
        let mut hasher = Sha256::new();
        hasher.update(canonical_policy_str.as_bytes());
        URL_SAFE_NO_PAD.encode(hasher.finalize())
    };

    let normalized = normalize_policy(&params.policy)?;
    let required = required_charsets(&normalized)?;
    if required.len() > normalized.max_length as usize {
        return Err(FfiError::PolicyImpossible {
            msg: "more required classes than maximum length.".to_string(),
        });
    }

    let pool = allowed_pool(&normalized);
    if pool.is_empty() {
        return Err(FfiError::PolicyImpossible {
            msg: "no allowed character set.".to_string(),
        });
    }

    let length = choose_length(&normalized, required.len());
    let needed_bytes = length * 2 + required.len();

    for attempt in 0..MAX_ATTEMPTS {
        let derived_bytes = derive_hkdf_bytes(
            &vinfo_bytes,
            &params,
            &canonical_policy_str,
            attempt,
            needed_bytes,
        )?;

        let mut chars = Vec::with_capacity(length);
        for i in 0..required.len() {
            chars.push(pick_char(&required[i], derived_bytes[i])?);
        }
        for i in required.len()..length {
            chars.push(pick_char(&pool, derived_bytes[i])?);
        }

        let shuffle_bytes = &derived_bytes[length..length * 2];
        let password = build_candidate(chars, shuffle_bytes);

        if password_satisfies_policy(&password, &normalized, &params.uid) {
            vinfo_bytes.zeroize();
            return Ok(EncodedPasswordResult {
                password,
                counter: params.counter,
                attempt,
                metadata: DeterministicPasswordMetadata {
                    version: 1,
                    algorithm: "upspa-hkdf-sha256-policy-v1".to_string(),
                    origin: params.origin,
                    uid: params.uid,
                    suid: params.suid,
                    counter: params.counter,
                    policy_hash: policy_hash_val,
                    attempt,
                },
            });
        }
    }

    vinfo_bytes.zeroize();
    Err(FfiError::MaxAttemptsExceeded)
}

#[uniffi::export]
pub fn toprf_client_begin(password: String) -> Result<ToprfBeginResult, FfiError> {
    use rand_core::OsRng;
    let mut rng = OsRng;
    let (state, blinded) = upspa_core::toprf::ToprfClient::begin(password.as_bytes(), &mut rng);
    Ok(ToprfBeginResult {
        r_b64: base64::engine::general_purpose::STANDARD.encode(state.r),
        blinded_b64: base64::engine::general_purpose::STANDARD.encode(blinded),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[derive(Deserialize)]
    struct GoldenVector {
        id: u32,
        description: String,
        input: GoldenInput,
        output: GoldenOutput,
    }

    #[derive(Deserialize)]
    struct GoldenInput {
        vinfo: String,
        origin: String,
        uid: String,
        suid: String,
        counter: u32,
        policy: PasswordPolicyInput,
    }

    #[derive(Deserialize)]
    struct GoldenOutput {
        password: String,
        counter: u32,
        attempt: u32,
        metadata: GoldenMetadata,
    }

    #[derive(Deserialize)]
    #[allow(dead_code)]
    struct GoldenMetadata {
        version: u32,
        algorithm: String,
        origin: String,
        uid: String,
        suid: String,
        counter: u32,
        #[serde(rename = "policyHash")]
        policy_hash: String,
        attempt: u32,
    }

    #[test]
    fn test_golden_vectors_parity() {
        let vectors_json = fs::read_to_string("../../rust-ffi-evidence/01-golden-vectors.json")
            .or_else(|_| fs::read_to_string("rust-ffi-evidence/01-golden-vectors.json"))
            .expect("Should load 01-golden-vectors.json");

        let vectors: Vec<GoldenVector> =
            serde_json::from_str(&vectors_json).expect("Parse golden vectors JSON");

        assert_eq!(vectors.len(), 20, "Should have exactly 20 test vectors");

        for vec in vectors {
            let params = DeterministicPasswordParams {
                vinfo: vec.input.vinfo,
                origin: vec.input.origin,
                uid: vec.input.uid,
                suid: vec.input.suid,
                counter: vec.input.counter,
                policy: vec.input.policy,
            };

            let res = encode_password_deterministically(params).unwrap_or_else(|e| {
                panic!("Failed vector {}: {} ({})", vec.id, vec.description, e)
            });

            assert_eq!(
                res.password, vec.output.password,
                "Password mismatch for vector {}: {}",
                vec.id, vec.description
            );
            assert_eq!(
                res.counter, vec.output.counter,
                "Counter mismatch for vector {}",
                vec.id
            );
            assert_eq!(
                res.attempt, vec.output.attempt,
                "Attempt mismatch for vector {}",
                vec.id
            );
            assert_eq!(
                res.metadata.policy_hash, vec.output.metadata.policy_hash,
                "Policy hash mismatch for vector {}",
                vec.id
            );
            assert_eq!(
                res.metadata.algorithm, vec.output.metadata.algorithm,
                "Algorithm mismatch for vector {}",
                vec.id
            );
        }
    }
}

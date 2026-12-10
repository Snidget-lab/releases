//! Coordinator-side signing for the buyer's stable update manifest.
//!
//! This crate has no GitHub client, installer access, or publication code. It
//! binds a manifest to the final MSI bytes and a fixed product-scoped release
//! destination, then verifies the emitted envelope before returning it.

use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::Write,
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::{DateTime, SecondsFormat, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub const SIGNATURE_DOMAIN_V1: &[u8] = b"heat-toolkit/update-manifest/v1\0";
pub const ARCHIVE_INDEX_SIGNATURE_DOMAIN_V1: &[u8] = b"heat-toolkit/private-archive-index/v1\0";
pub const MAX_ENVELOPE_BYTES: usize = 16 * 1024;
pub const MAX_PAYLOAD_BYTES: usize = 8 * 1024;
pub const MAX_ASSET_SIZE_BYTES: u64 = 2_000_000_000;
pub const MAX_ARCHIVE_INDEX_BYTES: usize = 1024 * 1024;
const KEYRING_FINGERPRINT_DOMAIN: &[u8] = b"heat-toolkit/update-public-keyring/v1\0";
const FIXTURE_PUBLIC_KEYS: [[u8; 32]; 3] = [
    [
        0x55, 0x5f, 0x46, 0x9c, 0x22, 0x18, 0x8e, 0x90, 0x01, 0x5b, 0xdd, 0x85, 0xb8, 0x89, 0x67,
        0x8d, 0x45, 0x9f, 0x86, 0xbd, 0xf8, 0xf7, 0xbd, 0x34, 0x97, 0x1b, 0x10, 0xb9, 0xb3, 0x85,
        0x86, 0x09,
    ],
    [
        0x2f, 0x0a, 0x7b, 0x29, 0xf5, 0x36, 0x52, 0x00, 0x5c, 0xd4, 0x72, 0x0a, 0x3f, 0xe7, 0xac,
        0xd0, 0x8c, 0x85, 0xa4, 0xe2, 0x9c, 0xd6, 0xf4, 0x8d, 0x19, 0x05, 0xe2, 0x76, 0xda, 0xc6,
        0xff, 0xef,
    ],
    [
        0x21, 0x52, 0xf8, 0xd1, 0x9b, 0x79, 0x1d, 0x24, 0x45, 0x32, 0x42, 0xe1, 0x5f, 0x2e, 0xab,
        0x6c, 0xb7, 0xcf, 0xfa, 0x7b, 0x6a, 0x5e, 0xd3, 0x00, 0x97, 0x96, 0x0e, 0x06, 0x98, 0x81,
        0xdb, 0x12,
    ],
];

#[derive(Clone, Debug)]
pub struct SigningProfile {
    pub product_id: String,
    pub version: String,
    pub repository: String,
    pub keyring_text: String,
    pub keyring_fingerprint: String,
    pub primary_key_id: String,
    pub allowed_url_rules: String,
}

#[derive(Debug, Eq, PartialEq)]
pub enum ManifestError {
    InvalidProfile,
    InvalidAsset,
    SigningKeyMismatch,
    InvalidManifest,
    AssetMismatch,
    OutputExists,
    Io,
}

impl std::fmt::Display for ManifestError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidProfile => "update manifest signing profile is invalid",
            Self::InvalidAsset => "buyer MSI is invalid or exceeds the supported size limit",
            Self::SigningKeyMismatch => {
                "update signing seed does not match the approved primary key"
            }
            Self::InvalidManifest => "update manifest failed strict v1 verification",
            Self::AssetMismatch => "MSI bytes differ from the signed update manifest",
            Self::OutputExists => "manifest output already exists and will not be overwritten",
            Self::Io => "update manifest file operation failed",
        })
    }
}

impl std::error::Error for ManifestError {}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EnvelopeV1 {
    schema: u8,
    key_id: String,
    payload_base64: String,
    signature_base64: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PayloadV1 {
    product_id: String,
    channel: String,
    version: String,
    platform: String,
    signing_key_id: String,
    published_at_utc: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    min_supported_windows: Option<u32>,
    asset_url: String,
    asset_name: String,
    size_bytes: u64,
    sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    release_notes_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    release_notes: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ArchiveIndexSignatureV1 {
    schema: u8,
    key_id: String,
    product_id: String,
    version: String,
    payload_sha256: String,
    signature_base64: String,
}

struct ValidatedProfile {
    product_id: String,
    version: String,
    primary_public_key: [u8; 32],
    asset_name: String,
    asset_url: String,
    release_notes_url: String,
}

/// Sign the exact final MSI bytes and verify the resulting v1 envelope.
pub fn sign_manifest(
    asset: &[u8],
    profile: &SigningProfile,
    seed: &[u8; 32],
    published_at_utc: &str,
) -> Result<Vec<u8>, ManifestError> {
    if asset.is_empty() || asset.len() as u64 > MAX_ASSET_SIZE_BYTES {
        return Err(ManifestError::InvalidAsset);
    }
    let validated = validate_profile(profile)?;
    let signing_key = SigningKey::from_bytes(seed);
    if signing_key.verifying_key().to_bytes() != validated.primary_public_key {
        return Err(ManifestError::SigningKeyMismatch);
    }
    let timestamp = canonical_timestamp(published_at_utc)?;
    let payload = PayloadV1 {
        product_id: validated.product_id,
        channel: "stable".into(),
        version: validated.version,
        platform: "windows-x86_64".into(),
        signing_key_id: profile.primary_key_id.clone(),
        published_at_utc: timestamp,
        min_supported_windows: None,
        asset_url: validated.asset_url,
        asset_name: validated.asset_name,
        size_bytes: asset.len() as u64,
        sha256: lower_hex(&Sha256::digest(asset)),
        release_notes_url: Some(validated.release_notes_url),
        release_notes: None,
    };
    let payload_bytes = serde_json::to_vec(&payload).map_err(|_| ManifestError::InvalidManifest)?;
    if payload_bytes.is_empty() || payload_bytes.len() > MAX_PAYLOAD_BYTES {
        return Err(ManifestError::InvalidManifest);
    }
    let mut message = Vec::with_capacity(SIGNATURE_DOMAIN_V1.len() + payload_bytes.len());
    message.extend_from_slice(SIGNATURE_DOMAIN_V1);
    message.extend_from_slice(&payload_bytes);
    let signature = signing_key.sign(&message);
    let envelope = EnvelopeV1 {
        schema: 1,
        key_id: profile.primary_key_id.clone(),
        payload_base64: URL_SAFE_NO_PAD.encode(&payload_bytes),
        signature_base64: URL_SAFE_NO_PAD.encode(signature.to_bytes()),
    };
    let encoded = serde_json::to_vec(&envelope).map_err(|_| ManifestError::InvalidManifest)?;
    if encoded.len() > MAX_ENVELOPE_BYTES {
        return Err(ManifestError::InvalidManifest);
    }
    verify_manifest_asset(asset, &encoded, profile)?;
    Ok(encoded)
}

/// Verify structure, keyring signature, product policy, and exact MSI digest.
pub fn verify_manifest_asset(
    asset: &[u8],
    manifest_bytes: &[u8],
    profile: &SigningProfile,
) -> Result<(), ManifestError> {
    if asset.is_empty() || asset.len() as u64 > MAX_ASSET_SIZE_BYTES {
        return Err(ManifestError::InvalidAsset);
    }
    if manifest_bytes.is_empty() || manifest_bytes.len() > MAX_ENVELOPE_BYTES {
        return Err(ManifestError::InvalidManifest);
    }
    let validated = validate_profile(profile)?;
    let envelope: EnvelopeV1 =
        serde_json::from_slice(manifest_bytes).map_err(|_| ManifestError::InvalidManifest)?;
    if serde_json::to_vec(&envelope).map_err(|_| ManifestError::InvalidManifest)? != manifest_bytes
    {
        return Err(ManifestError::InvalidManifest);
    }
    if envelope.schema != 1 || envelope.key_id != profile.primary_key_id {
        return Err(ManifestError::InvalidManifest);
    }
    let payload_base64 = envelope.payload_base64;
    let payload_bytes = URL_SAFE_NO_PAD
        .decode(&payload_base64)
        .map_err(|_| ManifestError::InvalidManifest)?;
    if payload_bytes.is_empty() || payload_bytes.len() > MAX_PAYLOAD_BYTES {
        return Err(ManifestError::InvalidManifest);
    }
    if URL_SAFE_NO_PAD.encode(&payload_bytes) != payload_base64 {
        return Err(ManifestError::InvalidManifest);
    }
    let payload: PayloadV1 =
        serde_json::from_slice(&payload_bytes).map_err(|_| ManifestError::InvalidManifest)?;
    if serde_json::to_vec(&payload).map_err(|_| ManifestError::InvalidManifest)? != payload_bytes {
        return Err(ManifestError::InvalidManifest);
    }
    let signature_base64 = envelope.signature_base64;
    let signature_bytes = URL_SAFE_NO_PAD
        .decode(&signature_base64)
        .map_err(|_| ManifestError::InvalidManifest)?;
    if URL_SAFE_NO_PAD.encode(&signature_bytes) != signature_base64 {
        return Err(ManifestError::InvalidManifest);
    }
    let signature =
        Signature::from_slice(&signature_bytes).map_err(|_| ManifestError::InvalidManifest)?;
    let verifying_key = VerifyingKey::from_bytes(&validated.primary_public_key)
        .map_err(|_| ManifestError::InvalidProfile)?;
    let mut message = Vec::with_capacity(SIGNATURE_DOMAIN_V1.len() + payload_bytes.len());
    message.extend_from_slice(SIGNATURE_DOMAIN_V1);
    message.extend_from_slice(&payload_bytes);
    verifying_key
        .verify_strict(&message, &signature)
        .map_err(|_| ManifestError::InvalidManifest)?;

    if payload.product_id != validated.product_id
        || payload.channel != "stable"
        || payload.version != validated.version
        || payload.platform != "windows-x86_64"
        || payload.signing_key_id != envelope.key_id
        || canonical_timestamp(&payload.published_at_utc).is_err()
        || payload.min_supported_windows.is_some()
        || payload.asset_url != validated.asset_url
        || payload.asset_name != validated.asset_name
        || payload.size_bytes != asset.len() as u64
        || payload.sha256 != lower_hex(&Sha256::digest(asset))
        || payload.release_notes_url.as_deref() != Some(validated.release_notes_url.as_str())
        || payload.release_notes.is_some()
    {
        return Err(ManifestError::AssetMismatch);
    }
    Ok(())
}

/// Sign the exact private archive index bytes with a purpose-specific domain.
pub fn sign_archive_index(
    index_bytes: &[u8],
    profile: &SigningProfile,
    seed: &[u8; 32],
) -> Result<Vec<u8>, ManifestError> {
    if index_bytes.is_empty() || index_bytes.len() > MAX_ARCHIVE_INDEX_BYTES {
        return Err(ManifestError::InvalidManifest);
    }
    let validated = validate_profile(profile)?;
    let signing_key = SigningKey::from_bytes(seed);
    if signing_key.verifying_key().to_bytes() != validated.primary_public_key {
        return Err(ManifestError::SigningKeyMismatch);
    }
    let message = archive_index_message(profile, index_bytes);
    let signature = signing_key.sign(&message);
    let envelope = ArchiveIndexSignatureV1 {
        schema: 1,
        key_id: profile.primary_key_id.clone(),
        product_id: profile.product_id.clone(),
        version: profile.version.clone(),
        payload_sha256: lower_hex(&Sha256::digest(index_bytes)),
        signature_base64: URL_SAFE_NO_PAD.encode(signature.to_bytes()),
    };
    let encoded = serde_json::to_vec(&envelope).map_err(|_| ManifestError::InvalidManifest)?;
    verify_archive_index(index_bytes, &encoded, profile)?;
    Ok(encoded)
}

/// Verify an archive index signature, its exact bytes, and its product/version binding.
pub fn verify_archive_index(
    index_bytes: &[u8],
    signature_bytes: &[u8],
    profile: &SigningProfile,
) -> Result<(), ManifestError> {
    if index_bytes.is_empty()
        || index_bytes.len() > MAX_ARCHIVE_INDEX_BYTES
        || signature_bytes.is_empty()
        || signature_bytes.len() > MAX_ENVELOPE_BYTES
    {
        return Err(ManifestError::InvalidManifest);
    }
    let validated = validate_profile(profile)?;
    let envelope: ArchiveIndexSignatureV1 =
        serde_json::from_slice(signature_bytes).map_err(|_| ManifestError::InvalidManifest)?;
    if serde_json::to_vec(&envelope).map_err(|_| ManifestError::InvalidManifest)? != signature_bytes
        || envelope.schema != 1
        || envelope.key_id != profile.primary_key_id
        || envelope.product_id != profile.product_id
        || envelope.version != profile.version
        || envelope.payload_sha256 != lower_hex(&Sha256::digest(index_bytes))
    {
        return Err(ManifestError::InvalidManifest);
    }
    let signature_bytes = URL_SAFE_NO_PAD
        .decode(&envelope.signature_base64)
        .map_err(|_| ManifestError::InvalidManifest)?;
    if URL_SAFE_NO_PAD.encode(&signature_bytes) != envelope.signature_base64 {
        return Err(ManifestError::InvalidManifest);
    }
    let signature =
        Signature::from_slice(&signature_bytes).map_err(|_| ManifestError::InvalidManifest)?;
    let verifying_key = VerifyingKey::from_bytes(&validated.primary_public_key)
        .map_err(|_| ManifestError::InvalidProfile)?;
    verifying_key
        .verify_strict(&archive_index_message(profile, index_bytes), &signature)
        .map_err(|_| ManifestError::InvalidManifest)
}

fn archive_index_message(profile: &SigningProfile, index_bytes: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(
        ARCHIVE_INDEX_SIGNATURE_DOMAIN_V1.len()
            + profile.product_id.len()
            + profile.version.len()
            + index_bytes.len()
            + 2,
    );
    message.extend_from_slice(ARCHIVE_INDEX_SIGNATURE_DOMAIN_V1);
    message.extend_from_slice(profile.product_id.as_bytes());
    message.push(0);
    message.extend_from_slice(profile.version.as_bytes());
    message.push(0);
    message.extend_from_slice(index_bytes);
    message
}

/// Read a seed from one named environment variable without exposing it in args.
pub fn signing_seed_from_environment(name: &str) -> Result<Zeroizing<[u8; 32]>, ManifestError> {
    if !valid_environment_name(name) {
        return Err(ManifestError::InvalidProfile);
    }
    let encoded = Zeroizing::new(std::env::var(name).map_err(|_| ManifestError::InvalidProfile)?);
    decode_hex_32(&encoded)
        .map(Zeroizing::new)
        .ok_or(ManifestError::InvalidProfile)
}

/// Derive a public-only update keyring description from one protected seed.
pub fn public_keyring_from_seed(
    seed: &[u8; 32],
    key_id: &str,
) -> Result<(String, String), ManifestError> {
    if !valid_key_id(key_id) {
        return Err(ManifestError::InvalidProfile);
    }
    let public = SigningKey::from_bytes(seed).verifying_key().to_bytes();
    let mut keys = BTreeMap::new();
    keys.insert(key_id.to_owned(), public);
    Ok((
        format!("{key_id}:{}", lower_hex(&public)),
        keyring_fingerprint(&keys),
    ))
}

/// Write a manifest to a new file without replacing an existing path.
pub fn write_new(path: &Path, bytes: &[u8]) -> Result<(), ManifestError> {
    let parent = path.parent().ok_or(ManifestError::Io)?;
    if !parent.is_dir() || path.file_name().is_none() {
        return Err(ManifestError::Io);
    }
    static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(1);
    let mut temporary_path = None;
    let mut temporary_file = None;
    for _ in 0..32 {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| ManifestError::Io)?
            .as_nanos();
        let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(
            ".heat3-update-manifest-{}-{now}-{id}.tmp",
            std::process::id()
        ));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => {
                temporary_path = Some(candidate);
                temporary_file = Some(file);
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return Err(ManifestError::Io),
        }
    }
    let temporary_path = temporary_path.ok_or(ManifestError::Io)?;
    let mut temporary_file = temporary_file.ok_or(ManifestError::Io)?;
    let write_result = temporary_file
        .write_all(bytes)
        .and_then(|()| temporary_file.sync_all());
    drop(temporary_file);
    if write_result.is_err() {
        let _ = fs::remove_file(&temporary_path);
        return Err(ManifestError::Io);
    }
    let result = match fs::hard_link(&temporary_path, path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            Err(ManifestError::OutputExists)
        }
        Err(_) => Err(ManifestError::Io),
    };
    if fs::remove_file(&temporary_path).is_err() && result.is_ok() {
        return Err(ManifestError::Io);
    }
    result
}

fn validate_profile(profile: &SigningProfile) -> Result<ValidatedProfile, ManifestError> {
    if !valid_buyer_repository(&profile.repository)
        || !valid_product_id(&profile.product_id)
        || !canonical_stable_version(&profile.version)
        || !valid_key_id(&profile.primary_key_id)
        || !valid_url_rules(&profile.allowed_url_rules, &profile.repository)
        || profile.keyring_text.is_empty()
        || profile.keyring_text.len() > 4096
        || profile.keyring_text.chars().any(char::is_control)
        || !is_lower_sha256(&profile.keyring_fingerprint)
    {
        return Err(ManifestError::InvalidProfile);
    }
    let keyring = parse_keyring(&profile.keyring_text)?;
    if keyring_fingerprint(&keyring) != profile.keyring_fingerprint {
        return Err(ManifestError::InvalidProfile);
    }
    let primary_public_key = *keyring
        .get(&profile.primary_key_id)
        .ok_or(ManifestError::InvalidProfile)?;
    let asset_name = format!("heat3_povorotnik-{}.msi", profile.version);
    let asset_url = format!(
        "https://github.com/{}/{}/releases/download/{}-v{}/{}",
        "Snidget-lab", "releases", profile.product_id, profile.version, asset_name
    );
    let release_notes_url = format!(
        "https://github.com/{}/{}/releases/tag/{}-v{}",
        "Snidget-lab", "releases", profile.product_id, profile.version
    );
    Ok(ValidatedProfile {
        product_id: profile.product_id.clone(),
        version: profile.version.clone(),
        primary_public_key,
        asset_name,
        asset_url,
        release_notes_url,
    })
}

fn parse_keyring(spec: &str) -> Result<BTreeMap<String, [u8; 32]>, ManifestError> {
    let mut keys = BTreeMap::new();
    let mut unique_public = std::collections::BTreeSet::new();
    for entry in spec.split(';') {
        let (key_id, public_hex) = entry.split_once(':').ok_or(ManifestError::InvalidProfile)?;
        let public = decode_hex_32(public_hex).ok_or(ManifestError::InvalidProfile)?;
        if !valid_key_id(key_id)
            || key_id.starts_with("test-")
            || key_id.starts_with("fixture-")
            || FIXTURE_PUBLIC_KEYS.contains(&public)
            || !unique_public.insert(public)
            || keys.insert(key_id.to_owned(), public).is_some()
        {
            return Err(ManifestError::InvalidProfile);
        }
        let verifying_key =
            VerifyingKey::from_bytes(&public).map_err(|_| ManifestError::InvalidProfile)?;
        if verifying_key.is_weak() {
            return Err(ManifestError::InvalidProfile);
        }
    }
    if keys.is_empty() {
        return Err(ManifestError::InvalidProfile);
    }
    Ok(keys)
}

fn keyring_fingerprint(keys: &BTreeMap<String, [u8; 32]>) -> String {
    let mut digest = Sha256::new();
    digest.update(KEYRING_FINGERPRINT_DOMAIN);
    for (key_id, public) in keys {
        let id = key_id.as_bytes();
        digest.update((id.len() as u16).to_be_bytes());
        digest.update(id);
        digest.update(public);
    }
    lower_hex(&digest.finalize())
}

fn valid_buyer_repository(value: &str) -> bool {
    let Some((owner, name)) = value.split_once('/') else {
        return false;
    };
    owner == "Snidget-lab"
        && !name.is_empty()
        && name.len() <= 100
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        && !matches!(
            name.to_ascii_lowercase().as_str(),
            "private-releases" | "heat-toolkit"
        )
}

fn valid_url_rules(value: &str, repository: &str) -> bool {
    if value.is_empty() || value.len() > 4096 || value.chars().any(char::is_control) {
        return false;
    }
    let mut has_github = false;
    let mut unique = std::collections::BTreeSet::new();
    for entry in value.split(';') {
        let Some((host, path)) = entry.split_once('|') else {
            return false;
        };
        if !matches!(
            host,
            "github.com" | "objects.githubusercontent.com" | "release-assets.githubusercontent.com"
        ) || !is_safe_path_prefix(path)
            || !unique.insert((host, path))
        {
            return false;
        }
        if host == "github.com" {
            let expected_path = format!("/{repository}/releases/");
            if path != expected_path {
                return false;
            }
            has_github = true;
        }
    }
    has_github
}

fn is_safe_path_prefix(value: &str) -> bool {
    value.starts_with('/')
        && value.ends_with('/')
        && value.len() > 1
        && value.is_ascii()
        && !value.contains('%')
        && !value.contains('\\')
        && !value.contains("//")
        && value.split('/').all(|part| part != "." && part != "..")
        && value.as_bytes().iter().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'-' | b'_' | b'.' | b'~')
        })
}

fn canonical_timestamp(value: &str) -> Result<String, ManifestError> {
    let parsed = DateTime::parse_from_rfc3339(value).map_err(|_| ManifestError::InvalidProfile)?;
    let utc = parsed.with_timezone(&Utc);
    let canonical = utc.to_rfc3339_opts(SecondsFormat::Secs, true);
    if canonical != value {
        return Err(ManifestError::InvalidProfile);
    }
    Ok(canonical)
}

fn canonical_stable_version(value: &str) -> bool {
    if value.len() > 64 || !value.is_ascii() {
        return false;
    }
    semver::Version::parse(value).is_ok_and(|version| {
        version > semver::Version::new(0, 0, 0)
            && version.pre.is_empty()
            && version.build.is_empty()
            && version.to_string() == value
    })
}

fn valid_product_id(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        && value != "00000000000000000000000000000000"
}

fn valid_key_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value.as_bytes()[0].is_ascii_lowercase()
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-".contains(&byte)
        })
}

fn valid_environment_name(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 128
        && (bytes[0] == b'_' || bytes[0].is_ascii_uppercase())
        && bytes[1..]
            .iter()
            .all(|byte| *byte == b'_' || byte.is_ascii_uppercase() || byte.is_ascii_digit())
}

fn is_lower_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn decode_hex_32(value: &str) -> Option<[u8; 32]> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return None;
    }
    let mut decoded = [0; 32];
    for (index, slot) in decoded.iter_mut().enumerate() {
        *slot = (hex_nibble(value.as_bytes()[index * 2])? << 4)
            | hex_nibble(value.as_bytes()[index * 2 + 1])?;
    }
    Some(decoded)
}

fn hex_nibble(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        _ => None,
    }
}

fn lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut value = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        value.push(HEX[(byte >> 4) as usize] as char);
        value.push(HEX[(byte & 0x0f) as usize] as char);
    }
    value
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::SystemTime;

    fn fixture_key() -> ([u8; 32], SigningProfile) {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).unwrap();
        let public = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        let mut keys = BTreeMap::new();
        keys.insert("release-2026".to_owned(), public);
        let keyring_text = format!("release-2026:{}", lower_hex(&public));
        let profile = SigningProfile {
            product_id: "1234567890abcdef1234567890abcdef".into(),
            version: "2.0.0".into(),
            repository: "Snidget-lab/heat3-buyer-fixture".into(),
            keyring_fingerprint: keyring_fingerprint(&keys),
            keyring_text,
            primary_key_id: "release-2026".into(),
            allowed_url_rules: "github.com|/Snidget-lab/heat3-buyer-fixture/releases/".into(),
        };
        (seed, profile)
    }

    #[test]
    fn signs_and_verifies_exact_final_msi_bytes() {
        let (seed, profile) = fixture_key();
        let asset = b"synthetic Authenticode-final MSI bytes";
        let manifest = sign_manifest(asset, &profile, &seed, "2026-12-09T12:00:00Z").unwrap();
        verify_manifest_asset(asset, &manifest, &profile).unwrap();
        assert_eq!(
            verify_manifest_asset(b"different MSI bytes", &manifest, &profile),
            Err(ManifestError::AssetMismatch)
        );
        let mut noncanonical = manifest.clone();
        noncanonical.push(b' ');
        assert_eq!(
            verify_manifest_asset(asset, &noncanonical, &profile),
            Err(ManifestError::InvalidManifest)
        );
    }

    #[test]
    fn signs_and_verifies_exact_private_archive_index_bytes() {
        let (seed, profile) = fixture_key();
        let index = br#"{"schema_version":4,"product_id":"1234567890abcdef1234567890abcdef","version":"2.0.0","buyer_repository":"Snidget-lab/heat3-buyer-fixture","buyer_release_url":"https://github.com/Snidget-lab/heat3-buyer-fixture/releases/"}"#;
        let signature = sign_archive_index(index, &profile, &seed).unwrap();
        verify_archive_index(index, &signature, &profile).unwrap();

        let mut tampered = index.to_vec();
        tampered.push(b' ');
        assert_eq!(
            verify_archive_index(&tampered, &signature, &profile),
            Err(ManifestError::InvalidManifest)
        );
        let mut wrong_product = profile.clone();
        wrong_product.product_id = "ffffffffffffffffffffffffffffffff".into();
        assert_eq!(
            verify_archive_index(index, &signature, &wrong_product),
            Err(ManifestError::InvalidManifest)
        );
        let mut wrong_version = profile;
        wrong_version.version = "2.0.1".into();
        assert_eq!(
            verify_archive_index(index, &signature, &wrong_version),
            Err(ManifestError::InvalidManifest)
        );
    }

    #[test]
    fn archive_index_signature_is_domain_separated_and_canonical() {
        let (seed, profile) = fixture_key();
        let index = b"trusted index bytes";
        let signature_bytes = sign_archive_index(index, &profile, &seed).unwrap();
        let generic_message = {
            let mut message = SIGNATURE_DOMAIN_V1.to_vec();
            message.extend_from_slice(index);
            message
        };
        let envelope: ArchiveIndexSignatureV1 = serde_json::from_slice(&signature_bytes).unwrap();
        let decoded = URL_SAFE_NO_PAD.decode(envelope.signature_base64).unwrap();
        let signature = Signature::from_slice(&decoded).unwrap();
        let verifying_key = SigningKey::from_bytes(&seed).verifying_key();
        assert!(verifying_key
            .verify_strict(&generic_message, &signature)
            .is_err());

        let mut noncanonical = signature_bytes;
        noncanonical.push(b' ');
        assert_eq!(
            verify_archive_index(index, &noncanonical, &profile),
            Err(ManifestError::InvalidManifest)
        );
    }

    #[test]
    fn rejects_wrong_seed_keyring_and_noncanonical_timestamp() {
        let (seed, profile) = fixture_key();
        let other_seed = [0x5a; 32];
        assert_eq!(
            sign_manifest(b"MSI", &profile, &other_seed, "2026-12-09T12:00:00Z"),
            Err(ManifestError::SigningKeyMismatch)
        );
        assert!(sign_manifest(b"MSI", &profile, &seed, "2026-12-09T12:00:00+00:00").is_err());
        let mut wrong_profile = profile;
        wrong_profile.keyring_fingerprint = "0".repeat(64);
        assert_eq!(
            sign_manifest(b"MSI", &wrong_profile, &seed, "2026-12-09T12:00:00Z"),
            Err(ManifestError::InvalidProfile)
        );
    }

    #[test]
    fn output_is_no_replace() {
        let path = std::env::temp_dir().join(format!(
            "heat3-update-manifest-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        write_new(&path, b"first").unwrap();
        assert_eq!(
            write_new(&path, b"second"),
            Err(ManifestError::OutputExists)
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"first");
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn fingerprint_is_key_order_independent() {
        let mut keys = BTreeMap::new();
        keys.insert("b-key".to_owned(), [2; 32]);
        keys.insert("a-key".to_owned(), [1; 32]);
        let order_a = keys.clone();
        let order_b =
            BTreeMap::from([("a-key".to_owned(), [1; 32]), ("b-key".to_owned(), [2; 32])]);
        assert_eq!(keyring_fingerprint(&order_a), keyring_fingerprint(&order_b));
    }

    #[test]
    fn rejects_fixture_key_names_and_redirect_rules_outside_the_release_boundary() {
        let (seed, mut profile) = fixture_key();
        profile.primary_key_id = "fixture-release".into();
        profile.keyring_text = profile
            .keyring_text
            .replace("release-2026", "fixture-release");
        let key = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        let mut keys = BTreeMap::new();
        keys.insert("fixture-release".to_owned(), key);
        profile.keyring_fingerprint = keyring_fingerprint(&keys);
        assert_eq!(
            sign_manifest(b"MSI", &profile, &seed, "2026-12-09T12:00:00Z"),
            Err(ManifestError::InvalidProfile)
        );

        let (_, mut profile) = fixture_key();
        profile.allowed_url_rules = "github.com|/".into();
        assert!(matches!(
            validate_profile(&profile),
            Err(ManifestError::InvalidProfile)
        ));

        profile.allowed_url_rules = "github.com|/Snidget-lab/releases/releases/".into();
        assert!(matches!(
            validate_profile(&profile),
            Err(ManifestError::InvalidProfile)
        ));

        let (_, mut coordinator_profile) = fixture_key();
        coordinator_profile.repository = "Snidget-lab/releases".into();
        coordinator_profile.allowed_url_rules = "github.com|/Snidget-lab/releases/releases/".into();
        assert!(validate_profile(&coordinator_profile).is_ok());
        coordinator_profile.repository = "Snidget-lab/heat-toolkit".into();
        coordinator_profile.allowed_url_rules =
            "github.com|/Snidget-lab/heat-toolkit/releases/".into();
        assert!(matches!(
            validate_profile(&coordinator_profile),
            Err(ManifestError::InvalidProfile)
        ));
    }

    #[test]
    #[ignore = "writes a synthetic signed manifest for explicit client-verifier interoperability QA"]
    fn export_client_interop_fixture() {
        let output = std::env::var_os("HEAT3_UPDATE_MANIFEST_INTEROP_FIXTURE_DIR")
            .expect("interop output directory must be explicitly provided");
        let root = Path::new(&output)
            .canonicalize()
            .expect("interop output directory must exist");
        let temp = std::env::temp_dir()
            .canonicalize()
            .expect("system temp directory must exist");
        let leaf = root
            .file_name()
            .and_then(|value| value.to_str())
            .unwrap_or_default();
        assert!(
            root.starts_with(temp),
            "interop fixture must stay under system temp"
        );
        assert!(leaf.starts_with("heat3-update-manifest-interop-"));
        assert!(std::fs::read_dir(&root).unwrap().next().is_none());

        let (seed, mut profile) = fixture_key();
        profile.product_id = "00000000000000000000000000000001".into();
        profile.version = "2.0.0".into();
        profile.repository = "Snidget-lab/releases".into();
        profile.allowed_url_rules = "github.com|/Snidget-lab/releases/releases/".into();
        let asset = b"synthetic Authenticode-final MSI bytes for client verifier interoperability";
        let manifest = sign_manifest(asset, &profile, &seed, "2026-12-09T12:00:00Z").unwrap();
        std::fs::write(root.join("heat3_povorotnik-2.0.0.msi"), asset).unwrap();
        std::fs::write(root.join("update-manifest-v1.json"), manifest).unwrap();
        let public_profile = serde_json::json!({
            "product_id": profile.product_id,
            "version": profile.version,
            "repository": profile.repository,
            "keyring_text": profile.keyring_text,
            "keyring_fingerprint": profile.keyring_fingerprint,
            "primary_key_id": profile.primary_key_id,
            "allowed_url_rules": profile.allowed_url_rules
        });
        std::fs::write(
            root.join("public-profile.json"),
            serde_json::to_vec(&public_profile).unwrap(),
        )
        .unwrap();
    }
}

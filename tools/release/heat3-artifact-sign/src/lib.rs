#![forbid(unsafe_code)]

use std::{
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const MANIFEST_MAGIC: &[u8; 8] = b"H3EXEV2\0";
const SIGNATURE_DOMAIN: &[u8] = b"HEAT Toolkit/executable integrity/v2\0";
const PUBLISHER_DOMAIN: &[u8] = b"HEAT Toolkit/executable publisher keys/v1\0";
const PROTECTED_MARKER_MAGIC: &[u8; 8] = b"H3PROT3\0";
const PROTECTED_MARKER_SECTION: &[u8; 8] = b".h3prot\0";
const PROTECTED_MARKER_LEN: usize = 92;
const MAX_MANIFEST_BYTES: usize = 196;
const MAX_EXECUTABLE_BYTES: u64 = 512 * 1024 * 1024;

const FIXTURE_PUBLIC_KEYS: [&str; 6] = [
    "70df9e2279adbec6d12bf2921184c9222eb24ed852005bf640139f52e59cd9ae",
    "353c8a7feeca38b2c4536e0bd2586fdb18d070e50e059f1d43f8bfefb97a7ce1",
    "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737",
    "a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0",
    "5b6489c9c7fd0dcf50545e7c164886ef40491ec06c7f1b123041797e8117535e",
    "2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed3009760e069881db102",
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Application {
    Buyer = 1,
    Seller = 2,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Target {
    application: Application,
    product_id: [u8; 16],
    version: String,
}

impl Target {
    pub fn new(application: &str, product_id: Option<&str>, version: &str) -> Result<Self, String> {
        if version.is_empty()
            || version.len() > 64
            || !version
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'+'))
        {
            return Err("version must be 1..64 ASCII letters, digits, dot, plus, or hyphen".into());
        }

        let application = match (application, product_id) {
            ("buyer", Some(_)) => Application::Buyer,
            ("buyer", None) => return Err("buyer target requires a nonzero Product ID".into()),
            ("seller", None) => Application::Seller,
            ("seller", Some(_)) => {
                return Err("seller target must not specify a buyer Product ID".into())
            }
            _ => return Err("application must be buyer or seller".into()),
        };

        let product_id = match (application, product_id) {
            (Application::Buyer, Some(value)) => parse_product_id(value)?,
            (Application::Seller, None) => [0; 16],
            _ => return Err("invalid product identity for application".into()),
        };

        Ok(Self {
            application,
            product_id,
            version: version.to_owned(),
        })
    }
}

#[derive(Clone, Debug)]
pub struct PublicKeys {
    entries: Vec<(u8, [u8; 32])>,
    canonical: String,
    fingerprint: [u8; 32],
}

impl PublicKeys {
    pub fn parse(spec: &str, expected_fingerprint: &str) -> Result<Self, String> {
        if spec.is_empty() || spec.len() > 1024 {
            return Err("publisher public-key specification has an invalid length".into());
        }

        let mut entries = Vec::new();
        for entry in spec.trim().split(';') {
            let (id, public) = entry
                .split_once(':')
                .ok_or_else(|| "publisher public-key specification is invalid".to_owned())?;
            if public.contains(':') || entries.len() >= 8 {
                return Err(
                    "publisher public-key specification has too many or malformed entries".into(),
                );
            }
            let id = id
                .parse::<u8>()
                .ok()
                .filter(|id| (1..=254).contains(id))
                .ok_or_else(|| "production publisher key IDs must be in 1..254".to_owned())?;
            if entries.iter().any(|(previous, _)| *previous == id) {
                return Err("publisher public-key IDs must be unique".into());
            }
            let public: [u8; 32] = decode_hex(public)?
                .try_into()
                .map_err(|_| "publisher public key must be 32 bytes".to_owned())?;
            if is_fixture_public_key(&public) {
                return Err("known fixture publisher keys are forbidden in production".into());
            }
            let parsed = VerifyingKey::from_bytes(&public)
                .map_err(|_| "publisher public key is invalid".to_owned())?;
            if parsed.is_weak() {
                return Err("weak publisher public keys are forbidden".into());
            }
            entries.push((id, public));
        }
        if entries.is_empty() {
            return Err("publisher keyring must not be empty".into());
        }
        entries.sort_unstable_by_key(|(id, _)| *id);
        let canonical = entries
            .iter()
            .map(|(id, public)| format!("{id}:{}", encode_hex(public)))
            .collect::<Vec<_>>()
            .join(";");
        let fingerprint = publisher_fingerprint(&canonical);
        let expected = decode_lower_hex_32(expected_fingerprint).ok_or_else(|| {
            "publisher fingerprint must be 64 lowercase hex characters".to_owned()
        })?;
        if expected != fingerprint {
            return Err("publisher fingerprint does not match the canonical public keyring".into());
        }

        Ok(Self {
            entries,
            canonical,
            fingerprint,
        })
    }

    pub fn canonical_spec(&self) -> &str {
        &self.canonical
    }

    pub fn fingerprint_hex(&self) -> String {
        encode_hex(&self.fingerprint)
    }

    fn key(&self, id: u8) -> Option<&[u8; 32]> {
        self.entries
            .iter()
            .find(|(candidate, _)| *candidate == id)
            .map(|(_, key)| key)
    }
}

pub fn publisher_fingerprint(canonical_spec: &str) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(PUBLISHER_DOMAIN);
    hash.update(canonical_spec.as_bytes());
    hash.finalize().into()
}

pub fn sign_file(
    binary_path: &Path,
    target: &Target,
    key_id: u8,
    seed: &[u8; 32],
    keys: &PublicKeys,
) -> Result<(), String> {
    if !cfg!(windows) {
        return Err("executable signing is supported only on Windows".into());
    }
    if !(1..=254).contains(&key_id) {
        return Err("production publisher key ID must be in 1..254".into());
    }
    let signing_key = SigningKey::from_bytes(seed);
    let public = signing_key.verifying_key().to_bytes();
    if keys.key(key_id) != Some(&public) {
        return Err("private signing seed does not match the approved public key ID".into());
    }

    let mut binary = open_read_locked(binary_path)?;
    check_protected_marker(&mut binary, target, keys)?;
    let (size, digest) = hash_executable(&mut binary)?;
    let manifest = create_manifest(target, key_id, size, &digest, &signing_key);
    write_manifest_no_replace(binary_path, &manifest)?;
    verify_file(binary_path, target, keys)
}

pub fn verify_file(binary_path: &Path, target: &Target, keys: &PublicKeys) -> Result<(), String> {
    let mut binary = open_read_locked(binary_path)?;
    check_protected_marker(&mut binary, target, keys)?;
    let manifest_path = manifest_path(binary_path);
    let manifest = read_bounded_file(&manifest_path, MAX_MANIFEST_BYTES)?;
    verify_manifest(&mut binary, &manifest, target, keys)
}

pub fn manifest_path(binary_path: &Path) -> PathBuf {
    let mut value: OsString = binary_path.as_os_str().to_os_string();
    value.push(".integrity");
    PathBuf::from(value)
}

pub fn load_signing_seed(environment: &str) -> Result<Zeroizing<[u8; 32]>, String> {
    if !valid_environment_name(environment) {
        return Err("signing seed environment variable name is invalid".into());
    }
    let encoded = Zeroizing::new(
        std::env::var(environment)
            .map_err(|_| "required signing seed environment variable is missing".to_owned())?,
    );
    if encoded.len() != 64 {
        return Err("signing seed must contain exactly 64 hexadecimal characters".into());
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    for (index, pair) in encoded.as_bytes().chunks_exact(2).enumerate() {
        seed[index] = (hex_digit(pair[0])
            .ok_or_else(|| "signing seed encoding is invalid".to_owned())?
            << 4)
            | hex_digit(pair[1]).ok_or_else(|| "signing seed encoding is invalid".to_owned())?;
    }
    Ok(seed)
}

fn verify_manifest(
    binary: &mut File,
    manifest: &[u8],
    target: &Target,
    keys: &PublicKeys,
) -> Result<(), String> {
    if manifest.len() < 133
        || manifest.len() > MAX_MANIFEST_BYTES
        || &manifest[..8] != MANIFEST_MAGIC
    {
        return Err("executable integrity manifest is malformed".into());
    }
    let version_len = u16::from_le_bytes([manifest[26], manifest[27]]) as usize;
    let signed_len = 28usize
        .checked_add(version_len)
        .and_then(|value| value.checked_add(8 + 32))
        .ok_or_else(|| "executable integrity manifest is malformed".to_owned())?;
    if version_len == 0 || version_len > 64 || manifest.len() != signed_len + 64 {
        return Err("executable integrity manifest is malformed".into());
    }
    if manifest[8] != target.application as u8
        || manifest[10..26] != target.product_id
        || &manifest[28..28 + version_len] != target.version.as_bytes()
    {
        return Err(
            "executable integrity manifest belongs to a different application, product, or version"
                .into(),
        );
    }

    let key_id = manifest[9];
    let public = keys
        .key(key_id)
        .ok_or_else(|| "executable integrity manifest uses an untrusted key ID".to_owned())?;
    let verifying_key = VerifyingKey::from_bytes(public)
        .map_err(|_| "approved publisher public key is invalid".to_owned())?;
    let signature_bytes: [u8; 64] = manifest[signed_len..]
        .try_into()
        .map_err(|_| "executable integrity manifest signature is malformed".to_owned())?;
    let signature = Signature::from_bytes(&signature_bytes);
    let mut message = Vec::with_capacity(SIGNATURE_DOMAIN.len() + signed_len);
    message.extend_from_slice(SIGNATURE_DOMAIN);
    message.extend_from_slice(&manifest[..signed_len]);
    verifying_key
        .verify_strict(&message, &signature)
        .map_err(|_| "executable integrity signature is invalid".to_owned())?;

    let size_offset = 28 + version_len;
    let expected_size = u64::from_le_bytes(
        manifest[size_offset..size_offset + 8]
            .try_into()
            .map_err(|_| "executable integrity manifest is malformed".to_owned())?,
    );
    let expected_digest: [u8; 32] = manifest[size_offset + 8..size_offset + 40]
        .try_into()
        .map_err(|_| "executable integrity manifest is malformed".to_owned())?;
    let (actual_size, actual_digest) = hash_executable(binary)?;
    if actual_size != expected_size || actual_digest != expected_digest {
        return Err("executable bytes do not match the signed integrity manifest".into());
    }
    Ok(())
}

fn create_manifest(
    target: &Target,
    key_id: u8,
    size: u64,
    digest: &[u8; 32],
    signing_key: &SigningKey,
) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(MAX_MANIFEST_BYTES);
    bytes.extend_from_slice(MANIFEST_MAGIC);
    bytes.extend_from_slice(&[target.application as u8, key_id]);
    bytes.extend_from_slice(&target.product_id);
    bytes.extend_from_slice(&(target.version.len() as u16).to_le_bytes());
    bytes.extend_from_slice(target.version.as_bytes());
    bytes.extend_from_slice(&size.to_le_bytes());
    bytes.extend_from_slice(digest);
    let mut message = Vec::with_capacity(SIGNATURE_DOMAIN.len() + bytes.len());
    message.extend_from_slice(SIGNATURE_DOMAIN);
    message.extend_from_slice(&bytes);
    bytes.extend_from_slice(&signing_key.sign(&message).to_bytes());
    bytes
}

fn check_protected_marker(
    file: &mut File,
    target: &Target,
    keys: &PublicKeys,
) -> Result<(), String> {
    let file_size = file
        .metadata()
        .map_err(|_| "cannot inspect executable metadata".to_owned())?
        .len();
    file.seek(SeekFrom::Start(0))
        .map_err(|_| "cannot read executable image".to_owned())?;
    let mut dos = [0u8; 64];
    file.read_exact(&mut dos)
        .map_err(|_| "executable is not a supported protected PE image".to_owned())?;
    if &dos[..2] != b"MZ" {
        return Err("executable is not a supported protected PE image".into());
    }
    let nt_offset = u32::from_le_bytes(dos[60..64].try_into().unwrap()) as u64;
    if nt_offset > 1024 * 1024 {
        return Err("executable PE header offset is invalid".into());
    }
    file.seek(SeekFrom::Start(nt_offset))
        .map_err(|_| "executable PE header is unreadable".to_owned())?;
    let mut nt = [0u8; 24];
    file.read_exact(&mut nt)
        .map_err(|_| "executable PE header is unreadable".to_owned())?;
    if &nt[..4] != b"PE\0\0" || nt[4..6] != 0x8664u16.to_le_bytes() {
        return Err("executable must be an x64 PE image".into());
    }
    let sections = u16::from_le_bytes(nt[6..8].try_into().unwrap());
    let optional_size = u16::from_le_bytes(nt[20..22].try_into().unwrap());
    if !(1..=96).contains(&sections) || !(112..=4096).contains(&optional_size) {
        return Err("executable PE section table is invalid".into());
    }
    let mut optional = vec![0u8; usize::from(optional_size)];
    file.read_exact(&mut optional)
        .map_err(|_| "executable PE optional header is unreadable".to_owned())?;
    if optional[..2] != 0x20bu16.to_le_bytes()
        || u16::from_le_bytes(optional[70..72].try_into().unwrap()) & 0x4160 != 0x4160
    {
        return Err("executable must be a protected x64 PE32+ image".into());
    }

    let table_start = nt_offset + 24 + u64::from(optional_size);
    let mut marker_offset = None;
    for index in 0..sections {
        let offset = table_start + u64::from(index) * 40;
        file.seek(SeekFrom::Start(offset))
            .map_err(|_| "executable PE section table is unreadable".to_owned())?;
        let mut section = [0u8; 40];
        file.read_exact(&mut section)
            .map_err(|_| "executable PE section table is unreadable".to_owned())?;
        if &section[..8] == PROTECTED_MARKER_SECTION {
            if marker_offset.is_some() {
                return Err("executable contains multiple protected marker sections".into());
            }
            let marker_size = u32::from_le_bytes(section[16..20].try_into().unwrap());
            let flags = u32::from_le_bytes(section[36..40].try_into().unwrap());
            let raw_offset = u32::from_le_bytes(section[20..24].try_into().unwrap()) as u64;
            if marker_size < PROTECTED_MARKER_LEN as u32
                || flags & 0xA000_0000 != 0
                || raw_offset
                    .checked_add(u64::from(marker_size))
                    .is_none_or(|end| end > file_size)
            {
                return Err("protected marker section is not bounded read-only data".into());
            }
            marker_offset = Some(raw_offset);
        }
    }
    let marker_offset =
        marker_offset.ok_or_else(|| "executable has no protected build marker".to_owned())?;
    file.seek(SeekFrom::Start(marker_offset))
        .map_err(|_| "protected build marker is unreadable".to_owned())?;
    let mut actual = [0u8; PROTECTED_MARKER_LEN];
    file.read_exact(&mut actual)
        .map_err(|_| "protected build marker is unreadable".to_owned())?;
    if actual != protected_marker(target, keys) {
        return Err(
            "protected build marker does not match the approved product and keyring".into(),
        );
    }
    Ok(())
}

fn protected_marker(target: &Target, keys: &PublicKeys) -> [u8; PROTECTED_MARKER_LEN] {
    let mut marker = [0u8; PROTECTED_MARKER_LEN];
    marker[..8].copy_from_slice(PROTECTED_MARKER_MAGIC);
    marker[8] = target.application as u8;
    marker[9] = 3;
    marker[10..12].copy_from_slice(&31u16.to_le_bytes());
    marker[12..28].copy_from_slice(&target.product_id);
    marker[28..60].copy_from_slice(&Sha256::digest(target.version.as_bytes()));
    marker[60..].copy_from_slice(&keys.fingerprint);
    marker
}

fn hash_executable(file: &mut File) -> Result<(u64, [u8; 32]), String> {
    let initial_size = file
        .metadata()
        .map_err(|_| "cannot inspect executable metadata".to_owned())?
        .len();
    if initial_size == 0 || initial_size > MAX_EXECUTABLE_BYTES {
        return Err("executable size is outside the supported bound".into());
    }
    file.seek(SeekFrom::Start(0))
        .map_err(|_| "cannot read executable image".to_owned())?;
    let mut hash = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    let mut size = 0u64;
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|_| "cannot hash executable bytes".to_owned())?;
        if read == 0 {
            break;
        }
        size = size
            .checked_add(read as u64)
            .ok_or_else(|| "executable size overflow".to_owned())?;
        if size > MAX_EXECUTABLE_BYTES {
            return Err("executable size is outside the supported bound".into());
        }
        hash.update(&buffer[..read]);
    }
    let final_size = file
        .metadata()
        .map_err(|_| "cannot inspect executable metadata".to_owned())?
        .len();
    if size != initial_size || final_size != initial_size {
        return Err("executable changed while it was being signed or verified".into());
    }
    Ok((size, hash.finalize().into()))
}

fn open_read_locked(path: &Path) -> Result<File, String> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ);
    }
    options
        .open(path)
        .map_err(|_| "cannot open executable for read-only signing".to_owned())
}

fn read_bounded_file(path: &Path, maximum: usize) -> Result<Vec<u8>, String> {
    let file = open_read_locked(path)
        .map_err(|_| "integrity manifest is missing or unreadable".to_owned())?;
    let size = file
        .metadata()
        .map_err(|_| "integrity manifest metadata is unreadable".to_owned())?
        .len();
    if size > maximum as u64 {
        return Err("integrity manifest exceeds the supported bound".into());
    }
    let mut bytes = Vec::with_capacity(size as usize);
    file.take((maximum + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "integrity manifest is unreadable".to_owned())?;
    if bytes.len() > maximum {
        return Err("integrity manifest exceeds the supported bound".into());
    }
    Ok(bytes)
}

fn write_manifest_no_replace(binary_path: &Path, bytes: &[u8]) -> Result<(), String> {
    let destination = manifest_path(binary_path);
    let parent = destination
        .parent()
        .ok_or_else(|| "integrity manifest destination has no parent".to_owned())?;
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    for _ in 0..8 {
        let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let temp = parent.join(format!(
            ".heat3-integrity-{}-{sequence}.tmp",
            std::process::id()
        ));
        let mut file = match OpenOptions::new().write(true).create_new(true).open(&temp) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return Err("cannot create integrity manifest staging file".into()),
        };
        let write_result = file.write_all(bytes).and_then(|_| file.sync_all());
        drop(file);
        if write_result.is_err() {
            let _ = fs::remove_file(&temp);
            return Err("cannot write integrity manifest staging file".into());
        }
        let result = fs::hard_link(&temp, &destination);
        let _ = fs::remove_file(&temp);
        return match result {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                Err("integrity manifest already exists and will not be overwritten".into())
            }
            Err(_) => Err("cannot atomically publish integrity manifest".into()),
        };
    }
    Err("cannot allocate a unique integrity manifest staging file".into())
}

fn parse_product_id(value: &str) -> Result<[u8; 16], String> {
    if value.len() != 32
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err("Product ID must contain 32 lowercase hexadecimal characters".into());
    }
    let parsed = u128::from_str_radix(value, 16).map_err(|_| "Product ID is invalid".to_owned())?;
    if parsed == 0 {
        return Err("Product ID must be nonzero".into());
    }
    Ok(parsed.to_be_bytes())
}

fn decode_hex(value: &str) -> Result<Vec<u8>, String> {
    if value.is_empty() || !value.len().is_multiple_of(2) {
        return Err("hexadecimal value has an invalid length".into());
    }
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let high =
                hex_digit(pair[0]).ok_or_else(|| "hexadecimal value is invalid".to_owned())?;
            let low =
                hex_digit(pair[1]).ok_or_else(|| "hexadecimal value is invalid".to_owned())?;
            Ok((high << 4) | low)
        })
        .collect()
}

fn decode_lower_hex_32(value: &str) -> Option<[u8; 32]> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return None;
    }
    decode_hex(value).ok()?.try_into().ok()
}

fn hex_digit(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn is_fixture_public_key(public: &[u8; 32]) -> bool {
    let encoded = encode_hex(public);
    FIXTURE_PUBLIC_KEYS.contains(&encoded.as_str())
}

fn valid_environment_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 128
        && (bytes[0] == b'_' || bytes[0].is_ascii_uppercase())
        && bytes[1..]
            .iter()
            .all(|byte| *byte == b'_' || byte.is_ascii_uppercase() || byte.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        process::Command,
        sync::atomic::{AtomicU64, Ordering},
        time::SystemTime,
    };

    static SCRATCH_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            let stamp = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let sequence = SCRATCH_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "heat3-artifact-sign-{}-{stamp}-{sequence}",
                std::process::id()
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn fixture_key() -> (Zeroizing<[u8; 32]>, PublicKeys, String, String) {
        loop {
            let mut seed = Zeroizing::new([0u8; 32]);
            getrandom::fill(seed.as_mut()).unwrap();
            let public = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
            if is_fixture_public_key(&public) {
                continue;
            }
            let spec = format!("7:{}", encode_hex(&public));
            let fingerprint = encode_hex(&publisher_fingerprint(&spec));
            let keys = PublicKeys::parse(&spec, &fingerprint).unwrap();
            return (seed, keys, spec, fingerprint);
        }
    }

    fn protected_pe(target: &Target, keys: &PublicKeys) -> Vec<u8> {
        let mut bytes = vec![0u8; 0x400];
        bytes[..2].copy_from_slice(b"MZ");
        bytes[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        bytes[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        bytes[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        bytes[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes());
        let optional = 0x98;
        bytes[optional..optional + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        bytes[optional + 70..optional + 72].copy_from_slice(&0x4160u16.to_le_bytes());
        let section = optional + 0xf0;
        bytes[section..section + 8].copy_from_slice(PROTECTED_MARKER_SECTION);
        bytes[section + 16..section + 20].copy_from_slice(&0x100u32.to_le_bytes());
        bytes[section + 20..section + 24].copy_from_slice(&0x200u32.to_le_bytes());
        bytes[section + 36..section + 40].copy_from_slice(&0x4000_0040u32.to_le_bytes());
        bytes[0x200..0x200 + PROTECTED_MARKER_LEN].copy_from_slice(&protected_marker(target, keys));
        bytes
    }

    fn args(
        binary: &Path,
        application: &str,
        product_id: Option<&str>,
        version: &str,
        keys: &PublicKeys,
    ) -> Vec<String> {
        let mut values = vec![
            "--binary".to_owned(),
            binary.to_string_lossy().into_owned(),
            "--application".to_owned(),
            application.to_owned(),
            "--version".to_owned(),
            version.to_owned(),
            "--public-keys".to_owned(),
            keys.canonical_spec().to_owned(),
            "--fingerprint".to_owned(),
            keys.fingerprint_hex(),
        ];
        if let Some(product_id) = product_id {
            values.extend(["--product-id".to_owned(), product_id.to_owned()]);
        }
        values
    }

    #[test]
    fn manifest_signing_roundtrips_and_rejects_mismatches() {
        let (seed, keys, spec, fingerprint) = fixture_key();
        let product_id = "1234567890abcdef1234567890abcdef";
        let target = Target::new("buyer", Some(product_id), "2.0.0").unwrap();
        let scratch = Scratch::new();
        let binary = scratch.0.join("heat3_povorotnik.exe");
        fs::write(&binary, protected_pe(&target, &keys)).unwrap();

        sign_file(&binary, &target, 7, &seed, &keys).unwrap();
        verify_file(&binary, &target, &keys).unwrap();
        let manifest = fs::read(manifest_path(&binary)).unwrap();
        assert_eq!(manifest.len(), 28 + 5 + 8 + 32 + 64);
        assert!(
            sign_file(&binary, &target, 7, &seed, &keys).is_err(),
            "existing manifests must not be replaced"
        );
        assert_eq!(fs::read(manifest_path(&binary)).unwrap(), manifest);
        assert!(verify_file(
            &binary,
            &Target::new("buyer", Some("ffffffffffffffffffffffffffffffff"), "2.0.0").unwrap(),
            &keys
        )
        .is_err());

        let mut tampered = fs::read(&binary).unwrap();
        tampered[0x1f0] ^= 0x20;
        fs::write(&binary, tampered).unwrap();
        assert!(verify_file(&binary, &target, &keys).is_err());

        let _ = (spec, fingerprint);
    }

    #[test]
    fn protected_build_marker_must_match_profile_and_trust() {
        let (seed, keys, _, _) = fixture_key();
        let target =
            Target::new("buyer", Some("1234567890abcdef1234567890abcdef"), "2.0.0").unwrap();
        let scratch = Scratch::new();
        let binary = scratch.0.join("fixture.exe");
        fs::write(&binary, protected_pe(&target, &keys)).unwrap();
        let wrong_version =
            Target::new("buyer", Some("1234567890abcdef1234567890abcdef"), "2.0.1").unwrap();
        assert!(sign_file(&binary, &wrong_version, 7, &seed, &keys).is_err());
        assert!(!manifest_path(&binary).exists());
    }

    #[test]
    fn malformed_marker_section_is_rejected_before_writing_a_manifest() {
        let (seed, keys, _, _) = fixture_key();
        let target =
            Target::new("buyer", Some("1234567890abcdef1234567890abcdef"), "2.0.0").unwrap();
        let scratch = Scratch::new();
        let binary = scratch.0.join("malformed.exe");
        let mut bytes = protected_pe(&target, &keys);
        let section = 0x98 + 0xf0;
        bytes[section + 20..section + 24].copy_from_slice(&u32::MAX.to_le_bytes());
        fs::write(&binary, bytes).unwrap();

        assert!(sign_file(&binary, &target, 7, &seed, &keys).is_err());
        assert!(!manifest_path(&binary).exists());
    }

    #[test]
    fn keyring_rejects_wrong_fingerprint_and_test_key_id() {
        let (seed, keys, spec, fingerprint) = fixture_key();
        assert!(PublicKeys::parse(&spec, &"0".repeat(64)).is_err());
        assert!(Target::new("buyer", Some("00000000000000000000000000000000"), "2.0.0").is_err());
        assert!(Target::new("seller", Some("1234567890abcdef1234567890abcdef"), "0.1.0").is_err());
        assert!(Target::new("seller", None, "0.1.0").is_ok());
        assert_eq!(
            keys.key(7),
            Some(&SigningKey::from_bytes(&seed).verifying_key().to_bytes())
        );
        assert_eq!(fingerprint.len(), 64);
    }

    #[test]
    fn client_signer_interoperability_when_source_tool_is_provided() {
        let source_signer = match std::env::var("HEAT3_SOURCE_ARTIFACT_SIGNER") {
            Ok(path) if !path.is_empty() => path,
            _ if std::env::var("HEAT3_REQUIRE_SOURCE_ARTIFACT_SIGNER").as_deref() == Ok("1") => {
                panic!("required HEAT3_SOURCE_ARTIFACT_SIGNER is unavailable")
            }
            _ => return,
        };
        let (seed, keys, _, _) = fixture_key();
        let seed_hex = encode_hex(&*seed);
        let product_id = "1234567890abcdef1234567890abcdef";
        let target = Target::new("buyer", Some(product_id), "2.0.0").unwrap();
        let scratch = Scratch::new();
        let binary = scratch.0.join("interop.exe");
        fs::write(&binary, protected_pe(&target, &keys)).unwrap();

        sign_file(&binary, &target, 7, &seed, &keys).unwrap();
        let mut verify_args = vec!["verify".to_owned()];
        verify_args.extend(args(&binary, "buyer", Some(product_id), "2.0.0", &keys));
        let verified = Command::new(&source_signer)
            .args(&verify_args)
            .output()
            .unwrap();
        assert!(
            verified.status.success(),
            "source verifier rejected coordinator signature"
        );

        fs::remove_file(manifest_path(&binary)).unwrap();
        let mut sign_args = vec!["sign".to_owned()];
        sign_args.extend(args(&binary, "buyer", Some(product_id), "2.0.0", &keys));
        sign_args.extend(["--key-id".to_owned(), "7".to_owned()]);
        let signed = Command::new(&source_signer)
            .args(&sign_args)
            .env("HEAT3_ARTIFACT_SIGNING_SEED", seed_hex)
            .output()
            .unwrap();
        assert!(
            signed.status.success(),
            "source signer rejected the protected fixture"
        );
        verify_file(&binary, &target, &keys).unwrap();
    }
}

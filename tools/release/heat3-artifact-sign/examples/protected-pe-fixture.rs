use std::{env, fs, path::Path};

use ed25519_dalek::{SigningKey, VerifyingKey};
use heat3_artifact_sign::{publisher_fingerprint, PublicKeys, Target};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const PRODUCT_ID: &str = "1234567890abcdef1234567890abcdef";

fn main() -> Result<(), String> {
    let args = env::args().skip(1).collect::<Vec<_>>();
    if args.len() != 4 || args[0] != "--template" || args[2] != "--output" {
        return Err("usage: protected-pe-fixture --template <valid-pe.exe> --output <owned-empty-directory>".into());
    }
    let template_path = Path::new(&args[1]);
    let output_root = Path::new(&args[3]).to_owned();
    if !template_path.is_absolute() || !output_root.is_absolute() {
        return Err("fixture paths must be absolute".into());
    }
    let temp_root = env::temp_dir()
        .canonicalize()
        .map_err(|_| "system temporary directory is unavailable")?;
    let output_parent = output_root
        .parent()
        .ok_or("fixture output directory has no parent")?
        .canonicalize()
        .map_err(|_| "fixture output parent is unavailable")?;
    if !output_parent.starts_with(&temp_root)
        || !output_root
            .file_name()
            .and_then(|value| value.to_str())
            .unwrap_or_default()
            .starts_with("heat3-protected-pe-fixture-")
        || output_root.exists()
    {
        return Err("fixture output must be a new named directory under system temp".into());
    }
    let template_metadata =
        fs::symlink_metadata(template_path).map_err(|_| "valid PE template is unreadable")?;
    if !template_metadata.is_file()
        || template_metadata.file_type().is_symlink()
        || template_metadata.len() == 0
        || template_metadata.len() > 512 * 1024 * 1024
    {
        return Err("valid PE template must be a bounded regular file".into());
    }
    let template = fs::read(template_path).map_err(|_| "valid PE template is unreadable")?;
    fs::create_dir(&output_root).map_err(|_| "cannot create owned fixture output directory")?;
    let buyer_dir = output_root.join("buyer");
    let seller_dir = output_root.join("seller");
    fs::create_dir(&buyer_dir).map_err(|_| "cannot create buyer fixture directory")?;
    fs::create_dir(&seller_dir).map_err(|_| "cannot create seller fixture directory")?;

    let mut credentials = Vec::new();
    let buyer = artifact_profile("buyer", Some(PRODUCT_ID), "2.0.0", &template)?;
    fs::write(buyer_dir.join("heat3_povorotnik.exe"), &buyer.executable)
        .map_err(|_| "cannot write buyer PE fixture")?;
    fs::write(buyer_dir.join("heat-update-helper.exe"), &buyer.executable)
        .map_err(|_| "cannot write buyer helper PE fixture")?;
    credentials.push(format!(
        "HEAT3_BUYER_ARTIFACT_SEED={}\nHEAT3_BUYER_ARTIFACT_PUBLIC_KEYS={}\nHEAT3_BUYER_ARTIFACT_FINGERPRINT={}\nHEAT3_BUYER_ARTIFACT_KEY_ID=7\n",
        buyer.seed, buyer.public_keys, buyer.fingerprint
    ));

    let seller = artifact_profile("seller", None, "0.1.0", &template)?;
    fs::write(
        seller_dir.join("heat-license-manager.exe"),
        &seller.executable,
    )
    .map_err(|_| "cannot write seller PE fixture")?;
    credentials.push(format!(
        "HEAT3_SELLER_ARTIFACT_SEED={}\nHEAT3_SELLER_ARTIFACT_PUBLIC_KEYS={}\nHEAT3_SELLER_ARTIFACT_FINGERPRINT={}\nHEAT3_SELLER_ARTIFACT_KEY_ID=7\n",
        seller.seed, seller.public_keys, seller.fingerprint
    ));

    let update = random_key();
    let update_public = encode_hex(&SigningKey::from_bytes(&update).verifying_key().to_bytes());
    let update_id = "release-fixture";
    let update_keyring = format!("{update_id}:{update_public}");
    let update_fingerprint = update_keyring_fingerprint(update_id, &decode_hex_32(&update_public)?);
    credentials.push(format!(
        "HEAT3_UPDATE_SIGNING_SEED={}\nHEAT3_UPDATE_PUBLIC_KEYRING={}\nHEAT3_UPDATE_PUBLIC_KEYRING_FINGERPRINT={}\nHEAT3_UPDATE_PRIMARY_KEY_ID={}\n",
        encode_hex(&update[..]), update_keyring, update_fingerprint, update_id
    ));

    let license_seed = random_key();
    let license_public = SigningKey::from_bytes(&license_seed)
        .verifying_key()
        .to_bytes();
    let license_verifying_key = VerifyingKey::from_bytes(&license_public)
        .map_err(|_| "random license fixture key is invalid")?;
    if license_verifying_key.is_weak() {
        return Err("random license fixture key is weak".into());
    }
    let license_key_id = 1u8;
    let product_id =
        u128::from_str_radix(PRODUCT_ID, 16).map_err(|_| "fixture Product ID is invalid")?;
    let product_id_decimal = product_id.to_string();
    let mut license_digest = Sha256::new();
    license_digest.update(b"heat-toolkit/public-keyring/v2\0");
    license_digest.update(product_id.to_be_bytes());
    license_digest.update([license_key_id]);
    license_digest.update(license_public);
    let license_fingerprint = format!("sha256:{}", lower_hex(&license_digest.finalize()));
    let license_keyring = format!(
        "HEAT3-PUBLIC-KEYRING-V2\nproduct_id={product_id_decimal}\nkey={license_key_id}:{}\nfingerprint={license_fingerprint}\n",
        encode_hex(&license_public)
    );
    fs::write(
        output_root.join("license-public-keyring.txt"),
        license_keyring,
    )
    .map_err(|_| "cannot write temporary license public keyring")?;
    credentials.push(format!(
        "HEAT3_LICENSE_KEYRING_FINGERPRINT={license_fingerprint}\n"
    ));
    let credentials_path = output_root.join("fixture-credentials.env");
    fs::write(&credentials_path, credentials.join(""))
        .map_err(|_| "cannot write temporary fixture credentials")?;
    println!("Generated random, temporary buyer/seller protected PE fixtures.");
    Ok(())
}

struct ArtifactProfile {
    executable: Vec<u8>,
    seed: String,
    public_keys: String,
    fingerprint: String,
}

fn artifact_profile(
    application: &str,
    product_id: Option<&str>,
    version: &str,
    template: &[u8],
) -> Result<ArtifactProfile, String> {
    let seed = random_key();
    let public = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    let public_keys = format!("7:{}", encode_hex(&public));
    let fingerprint = encode_hex(&publisher_fingerprint(&public_keys));
    let keys = PublicKeys::parse(&public_keys, &fingerprint)?;
    Target::new(application, product_id, version)?;
    let marker = protected_marker(application, version, &keys.fingerprint_hex());
    let executable = patch_valid_pe(template, &marker)?;
    Ok(ArtifactProfile {
        executable,
        seed: encode_hex(&seed[..]),
        public_keys,
        fingerprint,
    })
}

fn random_key() -> Zeroizing<[u8; 32]> {
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(seed.as_mut()).expect("operating system random source failed");
    seed
}

fn protected_marker(application: &str, version: &str, fingerprint: &str) -> [u8; 92] {
    let mut marker = [0u8; 92];
    marker[..8].copy_from_slice(b"H3PROT3\0");
    marker[8] = if application == "buyer" { 1 } else { 2 };
    marker[9] = 3;
    marker[10..12].copy_from_slice(&31u16.to_le_bytes());
    if marker[8] == 1 {
        marker[12..28].copy_from_slice(&decode_hex_16(PRODUCT_ID).expect("fixed Product ID"));
    }
    marker[28..60].copy_from_slice(&Sha256::digest(version.as_bytes()));
    marker[60..92].copy_from_slice(&decode_hex_32(fingerprint).expect("canonical fingerprint"));
    marker
}

fn patch_valid_pe(template: &[u8], marker: &[u8; 92]) -> Result<Vec<u8>, String> {
    if template.len() < 128 || &template[..2] != b"MZ" {
        return Err("fixture template is not a PE image".into());
    }
    let mut output = template.to_vec();
    let pe = read_u32(&output, 0x3c)? as usize;
    if pe.checked_add(24).is_none_or(|end| end > output.len()) || &output[pe..pe + 4] != b"PE\0\0" {
        return Err("fixture template has an invalid PE header".into());
    }
    let section_count = read_u16(&output, pe + 6)? as usize;
    let optional_size = read_u16(&output, pe + 20)? as usize;
    let optional = pe + 24;
    if section_count == 0
        || section_count > 96
        || optional_size < 112
        || optional
            .checked_add(optional_size)
            .is_none_or(|end| end > output.len())
        || read_u16(&output, optional)? != 0x20b
    {
        return Err("fixture template is not a bounded x64 PE32+ image".into());
    }
    let dll_characteristics = read_u16(&output, optional + 70)? | 0x4160;
    output[optional + 70..optional + 72].copy_from_slice(&dll_characteristics.to_le_bytes());
    let table = optional + optional_size;
    let mut found = false;
    for index in 0..section_count {
        let section = table + index * 40;
        if section.checked_add(40).is_none_or(|end| end > output.len()) {
            return Err("fixture section table is out of bounds".into());
        }
        if &output[section..section + 8] != b".rsrc\0\0\0" {
            continue;
        }
        let virtual_size = read_u32(&output, section + 8)?.max(marker.len() as u32);
        let raw_size = read_u32(&output, section + 16)? as usize;
        let raw_offset = read_u32(&output, section + 20)? as usize;
        if raw_size < marker.len()
            || raw_offset
                .checked_add(raw_size)
                .is_none_or(|end| end > output.len())
        {
            return Err("fixture resource section cannot hold the protected marker".into());
        }
        output[section..section + 8].copy_from_slice(b".h3prot\0");
        output[section + 8..section + 12].copy_from_slice(&virtual_size.to_le_bytes());
        output[section + 36..section + 40].copy_from_slice(&0x4000_0040u32.to_le_bytes());
        output[raw_offset..raw_offset + marker.len()].copy_from_slice(marker);
        found = true;
        break;
    }
    if !found {
        return Err(
            "fixture template has no resource section to convert into a protected marker section"
                .into(),
        );
    }
    Ok(output)
}

fn update_keyring_fingerprint(key_id: &str, public: &[u8; 32]) -> String {
    let mut digest = Sha256::new();
    digest.update(b"heat-toolkit/update-public-keyring/v1\0");
    digest.update((key_id.len() as u16).to_be_bytes());
    digest.update(key_id.as_bytes());
    digest.update(public);
    lower_hex(&digest.finalize())
}

fn decode_hex_16(value: &str) -> Result<[u8; 16], String> {
    decode_hex(value)?
        .try_into()
        .map_err(|_| "invalid Product ID".into())
}

fn decode_hex_32(value: &str) -> Result<[u8; 32], String> {
    decode_hex(value)?
        .try_into()
        .map_err(|_| "invalid key bytes".into())
}

fn decode_hex(value: &str) -> Result<Vec<u8>, String> {
    if !value.len().is_multiple_of(2) || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("invalid hexadecimal fixture value".into());
    }
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let high = hex_nibble(pair[0])
                .ok_or_else(|| "invalid hexadecimal fixture value".to_owned())?;
            let low = hex_nibble(pair[1])
                .ok_or_else(|| "invalid hexadecimal fixture value".to_owned())?;
            Ok((high << 4) | low)
        })
        .collect()
}

fn hex_nibble(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    lower_hex(bytes)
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

fn read_u16(bytes: &[u8], offset: usize) -> Result<u16, String> {
    let slice = bytes
        .get(offset..offset + 2)
        .ok_or("PE field is out of bounds")?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32, String> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or("PE field is out of bounds")?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicU64, Ordering},
    time::SystemTime,
};

use ed25519_dalek::{SigningKey, VerifyingKey};
use heat3_artifact_sign::publisher_fingerprint;
use sha2::{Digest, Sha256};

const PRODUCT_ID: &str = "1234567890abcdef1234567890abcdef";
const VERSION: &str = "2.0.0";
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
            "heat3-artifact-sign-cli-{}-{stamp}-{sequence}",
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

fn random_seed() -> [u8; 32] {
    let mut seed = [0; 32];
    getrandom::fill(&mut seed).unwrap();
    seed
}

fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn trust(seed: &[u8; 32]) -> (String, String) {
    let public = VerifyingKey::from(&SigningKey::from_bytes(seed)).to_bytes();
    let specification = format!("7:{}", encode_hex(&public));
    let fingerprint = encode_hex(&publisher_fingerprint(&specification));
    (specification, fingerprint)
}

fn protected_pe(application: &str, version: &str, fingerprint: &str) -> Vec<u8> {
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
    bytes[section..section + 8].copy_from_slice(b".h3prot\0");
    bytes[section + 16..section + 20].copy_from_slice(&0x100u32.to_le_bytes());
    bytes[section + 20..section + 24].copy_from_slice(&0x200u32.to_le_bytes());
    bytes[section + 36..section + 40].copy_from_slice(&0x4000_0040u32.to_le_bytes());

    let marker = &mut bytes[0x200..0x200 + 92];
    marker[..8].copy_from_slice(b"H3PROT3\0");
    marker[8] = if application == "buyer" { 1 } else { 2 };
    marker[9] = 3;
    marker[10..12].copy_from_slice(&31u16.to_le_bytes());
    if application == "buyer" {
        marker[12..28]
            .copy_from_slice(&u128::from_str_radix(PRODUCT_ID, 16).unwrap().to_be_bytes());
    }
    marker[28..60].copy_from_slice(&Sha256::digest(version.as_bytes()));
    let fingerprint = decode_hex(fingerprint);
    marker[60..].copy_from_slice(&fingerprint);
    bytes
}

fn decode_hex(value: &str) -> Vec<u8> {
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let text = std::str::from_utf8(pair).unwrap();
            u8::from_str_radix(text, 16).unwrap()
        })
        .collect()
}

fn binary_path(root: &Path) -> PathBuf {
    root.join("heat3_povorotnik.exe")
}

fn cli(command: &str, binary: &Path, application: &str, trust: &(String, String)) -> Command {
    let mut args = vec![
        command.to_owned(),
        "--binary".to_owned(),
        binary.display().to_string(),
        "--application".to_owned(),
        application.to_owned(),
    ];
    if application == "buyer" {
        args.extend(["--product-id".to_owned(), PRODUCT_ID.to_owned()]);
    }
    args.extend([
        "--version".to_owned(),
        VERSION.to_owned(),
        "--public-keys".to_owned(),
        trust.0.clone(),
        "--fingerprint".to_owned(),
        trust.1.clone(),
    ]);
    let mut command = Command::new(env!("CARGO_BIN_EXE_heat3-artifact-sign"));
    command.args(args);
    command
}

fn assert_success(output: &Output) {
    assert!(
        output.status.success(),
        "CLI failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn cli_signs_and_verifies_buyer_and_seller_without_printing_seeds() {
    let scratch = Scratch::new();

    for application in ["buyer", "seller"] {
        let seed = random_seed();
        let seed_hex = encode_hex(&seed);
        let trust = trust(&seed);
        let binary = binary_path(&scratch.0.join(application));
        fs::create_dir(binary.parent().unwrap()).unwrap();
        fs::write(&binary, protected_pe(application, VERSION, &trust.1)).unwrap();

        let mut sign = cli("sign", &binary, application, &trust);
        let signed = sign
            .args(["--key-id", "7"])
            .env("HEAT3_ARTIFACT_SIGNING_SEED", &seed_hex)
            .output()
            .unwrap();
        assert_success(&signed);
        assert!(!String::from_utf8_lossy(&signed.stdout).contains(&seed_hex));
        assert!(!String::from_utf8_lossy(&signed.stderr).contains(&seed_hex));
        assert!(PathBuf::from(format!("{}.integrity", binary.display())).exists());

        let verified = cli("verify", &binary, application, &trust)
            .output()
            .unwrap();
        assert_success(&verified);
    }
}

#[test]
fn cli_rejects_missing_signing_seed_without_creating_a_manifest() {
    let scratch = Scratch::new();
    let seed = random_seed();
    let trust = trust(&seed);
    let binary = binary_path(&scratch.0);
    fs::write(&binary, protected_pe("buyer", VERSION, &trust.1)).unwrap();

    let output = cli("sign", &binary, "buyer", &trust)
        .args(["--key-id", "7"])
        .env_remove("HEAT3_ARTIFACT_SIGNING_SEED")
        .output()
        .unwrap();

    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("environment variable is missing"));
    assert!(!PathBuf::from(format!("{}.integrity", binary.display())).exists());
}

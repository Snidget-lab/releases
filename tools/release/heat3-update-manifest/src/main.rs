use std::{env, fs::File, io::Read, path::PathBuf};

use heat3_update_manifest::{
    public_keyring_from_seed, sign_archive_index, sign_manifest, signing_seed_from_environment,
    verify_archive_index, verify_manifest_asset, write_new, SigningProfile,
    MAX_ARCHIVE_INDEX_BYTES, MAX_ASSET_SIZE_BYTES, MAX_ENVELOPE_BYTES,
};

struct Arguments {
    command: String,
    values: std::collections::BTreeMap<String, String>,
}

impl Arguments {
    fn parse(values: Vec<String>) -> Result<Self, String> {
        if values.is_empty() || values.len() > 32 {
            return Err("invalid command arguments".into());
        }
        let command = values[0].clone();
        let mut parsed = std::collections::BTreeMap::new();
        let mut index = 1;
        while index < values.len() {
            let key = values[index]
                .strip_prefix("--")
                .filter(|name| !name.is_empty())
                .ok_or_else(|| "expected a named option".to_owned())?;
            index += 1;
            let value = values
                .get(index)
                .filter(|value| !value.starts_with("--") && value.len() <= 4096)
                .ok_or_else(|| "missing or oversized option value".to_owned())?;
            if parsed.insert(key.to_owned(), value.clone()).is_some() {
                return Err("duplicate command option".into());
            }
            index += 1;
        }
        Ok(Self {
            command,
            values: parsed,
        })
    }

    fn required(&self, name: &str) -> Result<&str, String> {
        self.values
            .get(name)
            .map(String::as_str)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| format!("missing --{name}"))
    }

    fn allow(&self, names: &[&str]) -> Result<(), String> {
        if self.values.keys().any(|key| !names.contains(&key.as_str())) {
            return Err("unknown command option".into());
        }
        Ok(())
    }
}

fn main() {
    if let Err(error) = run() {
        eprintln!("HEAT3 update manifest: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let values = env::args().skip(1).collect::<Vec<_>>();
    if values.as_slice() == ["--help"] || values.as_slice() == ["-h"] {
        print_help();
        return Ok(());
    }
    let arguments = Arguments::parse(values)?;
    match arguments.command.as_str() {
        "derive-public-keyring" => {
            arguments.allow(&["primary-key-id", "signing-seed-env"])?;
            let key_id = arguments.required("primary-key-id")?;
            let seed_name = arguments
                .values
                .get("signing-seed-env")
                .map(String::as_str)
                .unwrap_or("HEAT3_UPDATE_SIGNING_SEED");
            let seed =
                signing_seed_from_environment(seed_name).map_err(|error| error.to_string())?;
            let (keyring, fingerprint) =
                public_keyring_from_seed(&seed, key_id).map_err(|error| error.to_string())?;
            println!("PublicKeyring={keyring}");
            println!("Fingerprint={fingerprint}");
        }
        "sign" => {
            arguments.allow(&[
                "msi",
                "manifest",
                "product-id",
                "version",
                "repository",
                "keyring",
                "keyring-fingerprint",
                "primary-key-id",
                "allowed-url-rules",
                "signing-seed-env",
                "published-at-utc",
            ])?;
            let msi = PathBuf::from(arguments.required("msi")?);
            let manifest = PathBuf::from(arguments.required("manifest")?);
            if !msi.is_absolute() || !manifest.is_absolute() {
                return Err("--msi and --manifest must be absolute paths".into());
            }
            if manifest.exists() {
                return Err("manifest output already exists and will not be overwritten".into());
            }
            let asset = read_bounded(&msi)?;
            let profile = profile(&arguments)?;
            let seed_name = arguments
                .values
                .get("signing-seed-env")
                .map(String::as_str)
                .unwrap_or("HEAT3_UPDATE_SIGNING_SEED");
            let seed =
                signing_seed_from_environment(seed_name).map_err(|error| error.to_string())?;
            let timestamp = arguments
                .values
                .get("published-at-utc")
                .cloned()
                .unwrap_or_else(|| {
                    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
                });
            let bytes = sign_manifest(&asset, &profile, &seed, &timestamp)
                .map_err(|error| error.to_string())?;
            write_new(&manifest, &bytes).map_err(|error| error.to_string())?;
            println!(
                "Signed and verified buyer update manifest for {} {} ({} bytes).",
                profile.product_id,
                profile.version,
                asset.len()
            );
        }
        "verify" => {
            arguments.allow(&[
                "msi",
                "manifest",
                "product-id",
                "version",
                "repository",
                "keyring",
                "keyring-fingerprint",
                "primary-key-id",
                "allowed-url-rules",
            ])?;
            let msi = PathBuf::from(arguments.required("msi")?);
            let manifest = PathBuf::from(arguments.required("manifest")?);
            if !msi.is_absolute() || !manifest.is_absolute() {
                return Err("--msi and --manifest must be absolute paths".into());
            }
            let asset = read_bounded(&msi)?;
            let manifest_bytes = read_manifest_bounded(&manifest)?;
            let profile = profile(&arguments)?;
            verify_manifest_asset(&asset, &manifest_bytes, &profile)
                .map_err(|error| error.to_string())?;
            println!(
                "Verified buyer update manifest for {} {}.",
                profile.product_id, profile.version
            );
        }
        "sign-archive-index" => {
            arguments.allow(&[
                "index",
                "signature",
                "product-id",
                "version",
                "repository",
                "keyring",
                "keyring-fingerprint",
                "primary-key-id",
                "allowed-url-rules",
                "signing-seed-env",
            ])?;
            let index = PathBuf::from(arguments.required("index")?);
            let signature = PathBuf::from(arguments.required("signature")?);
            if !index.is_absolute() || !signature.is_absolute() || signature.exists() {
                return Err(
                    "archive-index paths must be absolute and signature output must be new".into(),
                );
            }
            let index_bytes = read_bounded_file(&index, MAX_ARCHIVE_INDEX_BYTES, "archive index")?;
            let signing_profile = profile(&arguments)?;
            let seed_name = arguments
                .values
                .get("signing-seed-env")
                .map(String::as_str)
                .unwrap_or("HEAT3_UPDATE_SIGNING_SEED");
            let seed =
                signing_seed_from_environment(seed_name).map_err(|error| error.to_string())?;
            let bytes = sign_archive_index(&index_bytes, &signing_profile, &seed)
                .map_err(|error| error.to_string())?;
            write_new(&signature, &bytes).map_err(|error| error.to_string())?;
            println!("Signed the private archive index for the approved product and version.");
        }
        "verify-archive-index" => {
            arguments.allow(&[
                "index",
                "signature",
                "product-id",
                "version",
                "repository",
                "keyring",
                "keyring-fingerprint",
                "primary-key-id",
                "allowed-url-rules",
            ])?;
            let index = PathBuf::from(arguments.required("index")?);
            let signature = PathBuf::from(arguments.required("signature")?);
            if !index.is_absolute() || !signature.is_absolute() {
                return Err("archive-index paths must be absolute".into());
            }
            let index_bytes = read_bounded_file(&index, MAX_ARCHIVE_INDEX_BYTES, "archive index")?;
            let signature_bytes =
                read_bounded_file(&signature, MAX_ENVELOPE_BYTES, "archive-index signature")?;
            let signing_profile = profile(&arguments)?;
            verify_archive_index(&index_bytes, &signature_bytes, &signing_profile)
                .map_err(|error| error.to_string())?;
            println!("Verified the private archive index signature and product/version binding.");
        }
        _ => return Err("use sign, verify, sign-archive-index, or verify-archive-index".into()),
    }
    Ok(())
}

fn profile(arguments: &Arguments) -> Result<SigningProfile, String> {
    Ok(SigningProfile {
        product_id: arguments.required("product-id")?.to_owned(),
        version: arguments.required("version")?.to_owned(),
        repository: arguments.required("repository")?.to_owned(),
        keyring_text: arguments.required("keyring")?.to_owned(),
        keyring_fingerprint: arguments.required("keyring-fingerprint")?.to_owned(),
        primary_key_id: arguments.required("primary-key-id")?.to_owned(),
        allowed_url_rules: arguments.required("allowed-url-rules")?.to_owned(),
    })
}

fn read_bounded(path: &std::path::Path) -> Result<Vec<u8>, String> {
    read_bounded_file(path, MAX_ASSET_SIZE_BYTES as usize, "MSI")
}

fn read_bounded_file(
    path: &std::path::Path,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>, String> {
    let file = File::open(path).map_err(|_| format!("{label} file is missing or unreadable"))?;
    let metadata = file
        .metadata()
        .map_err(|_| format!("{label} file is missing or unreadable"))?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > max_bytes as u64 {
        return Err(format!("{label} size is outside the supported bound"));
    }
    let length = metadata.len();
    let mut bytes = Vec::with_capacity(length.min(max_bytes as u64) as usize);
    file.take(max_bytes as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| format!("{label} file is missing or unreadable"))?;
    if bytes.len() as u64 != length {
        return Err(format!("{label} changed while it was being read"));
    }
    Ok(bytes)
}

fn read_manifest_bounded(path: &std::path::Path) -> Result<Vec<u8>, String> {
    let file = File::open(path).map_err(|_| "manifest file is missing or unreadable".to_owned())?;
    let length = file
        .metadata()
        .map_err(|_| "manifest file is missing or unreadable".to_owned())?
        .len();
    if length == 0 || length > 16 * 1024 {
        return Err("manifest size is outside the supported bound".into());
    }
    let mut bytes = Vec::with_capacity(length as usize);
    file.take(16 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "manifest file is missing or unreadable".to_owned())?;
    if bytes.len() as u64 != length {
        return Err("manifest changed while it was being read".into());
    }
    Ok(bytes)
}

fn print_help() {
    println!("HEAT3 update manifest v1 signer\n\nUsage:\n  heat3-update-manifest derive-public-keyring --primary-key-id <id> [--signing-seed-env <name>]\n  heat3-update-manifest sign --msi <final-msi> --manifest <new-json> --product-id <hex> --version <x.y.z> --repository <owner/name> --keyring <id:hex;...> --keyring-fingerprint <sha256> --primary-key-id <id> --allowed-url-rules <host|/path/> [--signing-seed-env <name>] [--published-at-utc <timestamp>]\n  heat3-update-manifest verify --msi <final-msi> --manifest <json> --product-id <hex> --version <x.y.z> --repository <owner/name> --keyring <id:hex;...> --keyring-fingerprint <sha256> --primary-key-id <id> --allowed-url-rules <host|/path/>\n  heat3-update-manifest sign-archive-index --index <archive-index.json> --signature <new-signature.json> --product-id <hex> --version <x.y.z> --repository <owner/name> --keyring <id:hex;...> --keyring-fingerprint <sha256> --primary-key-id <id> --allowed-url-rules <host|/path/> [--signing-seed-env <name>]\n  heat3-update-manifest verify-archive-index --index <archive-index.json> --signature <signature.json> --product-id <hex> --version <x.y.z> --repository <owner/name> --keyring <id:hex;...> --keyring-fingerprint <sha256> --primary-key-id <id> --allowed-url-rules <host|/path/>\n\nArchive-index signatures use a purpose-specific domain and bind the exact index bytes, Product ID, version, and key ID. The signing seed is read only from a named environment variable; derive-public-keyring outputs public material only.");
}

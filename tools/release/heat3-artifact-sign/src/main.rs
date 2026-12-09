use std::{collections::BTreeMap, path::PathBuf};

use heat3_artifact_sign::{load_signing_seed, sign_file, verify_file, PublicKeys, Target};
use zeroize::Zeroizing;

struct Arguments {
    command: String,
    values: BTreeMap<String, String>,
}

impl Arguments {
    fn parse(values: Vec<String>) -> Result<Self, String> {
        if values.is_empty() || values.len() > 20 {
            return Err("invalid command arguments".into());
        }
        let command = values[0].clone();
        let mut parsed = BTreeMap::new();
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

    fn allow(&self, names: &[&str]) -> Result<(), String> {
        if self.values.keys().any(|key| !names.contains(&key.as_str())) {
            return Err("unknown command option".into());
        }
        Ok(())
    }

    fn required(&self, name: &str) -> Result<&str, String> {
        self.values
            .get(name)
            .map(String::as_str)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| format!("missing --{name}"))
    }

    fn binary_path(&self) -> Result<PathBuf, String> {
        let path = PathBuf::from(self.required("binary")?);
        if !path.is_absolute() {
            return Err("--binary must be an absolute path".into());
        }
        Ok(path)
    }

    fn target(&self) -> Result<Target, String> {
        Target::new(
            self.required("application")?,
            self.values.get("product-id").map(String::as_str),
            self.required("version")?,
        )
    }

    fn keys(&self) -> Result<PublicKeys, String> {
        PublicKeys::parse(self.required("public-keys")?, self.required("fingerprint")?)
    }
}

fn main() {
    if let Err(error) = run() {
        eprintln!("HEAT3 executable integrity: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let args = Arguments::parse(std::env::args().skip(1).collect())?;
    match args.command.as_str() {
        "public-info" => {
            args.allow(&["public-keys", "fingerprint"])?;
            let keys = args.keys()?;
            println!("PublicKeys={}", keys.canonical_spec());
            println!("Fingerprint={}", keys.fingerprint_hex());
        }
        "sign" => {
            args.allow(&[
                "binary",
                "application",
                "product-id",
                "version",
                "key-id",
                "signing-seed-env",
                "public-keys",
                "fingerprint",
            ])?;
            let binary = args.binary_path()?;
            let target = args.target()?;
            let keys = args.keys()?;
            let key_id = args
                .required("key-id")?
                .parse::<u8>()
                .ok()
                .filter(|id| (1..=254).contains(id))
                .ok_or_else(|| "production key ID must be in 1..254".to_owned())?;
            let environment = args
                .values
                .get("signing-seed-env")
                .map(String::as_str)
                .unwrap_or("HEAT3_ARTIFACT_SIGNING_SEED");
            let seed: Zeroizing<[u8; 32]> = load_signing_seed(environment)?;
            sign_file(&binary, &target, key_id, &seed, &keys)?;
            println!("Executable integrity signature created and verified.");
        }
        "verify" => {
            args.allow(&[
                "binary",
                "application",
                "product-id",
                "version",
                "public-keys",
                "fingerprint",
            ])?;
            let binary = args.binary_path()?;
            let target = args.target()?;
            let keys = args.keys()?;
            verify_file(&binary, &target, &keys)?;
            println!("Executable integrity verified for all file bytes.");
        }
        _ => return Err("use public-info, sign, or verify".into()),
    }
    Ok(())
}

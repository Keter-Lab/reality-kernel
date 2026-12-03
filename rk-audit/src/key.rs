//! The audit signing key (docs/design/phase-9.md §3.3, docs/design/phase-17.md).
//!
//! A dedicated Ed25519 key, generated on first start from the kernel RNG and
//! stored as its 32-byte seed, readable by root only. It is not derived from
//! any configured secret. Optionally, a second, post-quantum key
//! (SLH-DSA-SHA2-128f, phase 17) signs alongside it in hybrid mode; it is
//! purely additive and the Ed25519 key's format and tests are unchanged.

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use ed25519_dalek::{
    Signature, Signer as Ed25519Signer, SigningKey, Verifier as Ed25519Verifier, VerifyingKey,
};
use rand_core::{CryptoRng, RngCore};
use sha2::{Digest as _, Sha256};
use signature::{Keypair as _, Signer as _, Verifier as _};

pub const SEED_LEN: usize = 32;

/// The post-quantum algorithm used in hybrid mode (phase 17 §4.1).
pub type PqcAlg = slh_dsa::Sha2_128f;
/// The `alg` tag a hybrid `v3` trailer names (folded into its hash, §4.2).
pub const PQC_ALG_NAME: &str = "ed25519+slh-dsa-sha2-128f";

/// A `rand_core` RNG backed by the same kernel RNG [`fill_random`] uses, so
/// `slh_dsa::SigningKey::new` draws from `getrandom` like the Ed25519 key
/// does, without the crate's own doc-hidden, not-for-general-use internal
/// keygen entry point.
struct KernelRng;

impl RngCore for KernelRng {
    fn next_u32(&mut self) -> u32 {
        let mut buf = [0u8; 4];
        self.fill_bytes(&mut buf);
        u32::from_le_bytes(buf)
    }

    fn next_u64(&mut self) -> u64 {
        let mut buf = [0u8; 8];
        self.fill_bytes(&mut buf);
        u64::from_le_bytes(buf)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        // getrandom() failing (not just EINTR, already retried in
        // fill_random) is already treated as fatal everywhere else this
        // codebase uses it (`AuditKey::generate`, via `?`); there is no
        // sensible way to recover from it inside an RNG trait either.
        fill_random(dest).expect("getrandom");
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for KernelRng {}

/// Fills `buf` from the kernel RNG, retrying on `EINTR` (used for both the
/// Ed25519 seed and, via [`KernelRng`], the PQC key).
fn fill_random(buf: &mut [u8]) -> Result<()> {
    let mut filled = 0;
    while filled < buf.len() {
        // SAFETY: writes at most buf.len() - filled bytes into `buf`.
        let n =
            unsafe { libc::getrandom(buf[filled..].as_mut_ptr().cast(), buf.len() - filled, 0) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(err).context("getrandom");
        }
        filled += n as usize;
    }
    Ok(())
}

pub struct AuditKey {
    signing: SigningKey,
    /// Present only once a PQC key is attached (`with_pqc`/`load_or_create_pqc`,
    /// phase 17): hybrid mode is this field being `Some`, nothing else.
    pqc: Option<slh_dsa::SigningKey<PqcAlg>>,
}

impl AuditKey {
    pub fn from_seed(seed: [u8; SEED_LEN]) -> Self {
        Self {
            signing: SigningKey::from_bytes(&seed),
            pqc: None,
        }
    }

    /// A fresh key from the kernel RNG.
    pub fn generate() -> Result<Self> {
        let mut seed = [0u8; SEED_LEN];
        fill_random(&mut seed)?;
        Ok(Self::from_seed(seed))
    }

    /// Loads the key at `path`, creating it (0600, directory 0700) and its
    /// public half at `<path>.pub` when it does not exist. An existing key
    /// readable by anyone but its owner, owned by another user, or in a
    /// directory others can write is refused. A published `<path>.pub` is
    /// never rewritten: one that disagrees with the private key, or one that
    /// exists without it, is an error, because the published key is what
    /// verifiers trust (docs/audit.md).
    pub fn load_or_create(path: &Path) -> Result<Self> {
        let public = public_path(path);
        match fs::read(path) {
            Ok(bytes) => {
                check_location(path)?;
                let seed: [u8; SEED_LEN] = bytes.as_slice().try_into().with_context(|| {
                    format!("{}: expected a {SEED_LEN}-byte key", path.display())
                })?;
                let key = Self::from_seed(seed);
                key.publish(&public)?;
                Ok(key)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if public.exists() {
                    bail!(
                        "{}: a published audit public key exists without its private key {}; \
                         refusing to generate a new key that would replace it. If the key \
                         change is intended, move the old public key aside (keep it to verify \
                         the older segments) and start again",
                        public.display(),
                        path.display()
                    );
                }
                let key = Self::generate()?;
                if let Some(dir) = path.parent() {
                    fs::create_dir_all(dir)?;
                    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
                }
                let mut file = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(path)
                    .with_context(|| format!("create {}", path.display()))?;
                file.write_all(&key.signing.to_bytes())?;
                file.sync_all()?;
                key.publish(&public)?;
                Ok(key)
            }
            Err(e) => Err(e).with_context(|| format!("read {}", path.display())),
        }
    }

    /// Writes the public half to `path` unless it is there already; refuses
    /// to replace a different one.
    fn publish(&self, path: &Path) -> Result<()> {
        publish_bytes(path, &self.public_key())
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    pub fn key_id(&self) -> String {
        key_id_bytes(&self.public_key())
    }

    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.signing.sign(message).to_bytes()
    }

    /// Attaches a fresh PQC key from the kernel RNG; `self` must not already
    /// have one (callers go through `load_or_create_pqc`, which checks).
    fn generate_pqc(&mut self) {
        self.pqc = Some(slh_dsa::SigningKey::<PqcAlg>::new(&mut KernelRng));
    }

    /// Loads the PQC key at `path`, creating it (same 0600/0700/ownership
    /// discipline as the Ed25519 key, `check_location`/`publish_bytes`
    /// generalised rather than duplicated) and its public half at
    /// `<path>.pub` when it does not exist. Turns on hybrid mode for every
    /// batch `self` seals from here on (phase 17 §4.3: the segment header
    /// this key starts names the PQC public key, which is what makes a
    /// verifier require it).
    pub fn load_or_create_pqc(&mut self, path: &Path) -> Result<()> {
        let public = public_path(path);
        match fs::read(path) {
            Ok(bytes) => {
                check_location(path)?;
                let signing =
                    slh_dsa::SigningKey::<PqcAlg>::try_from(bytes.as_slice()).map_err(|_| {
                        anyhow::anyhow!("{}: not a valid PQC signing key", path.display())
                    })?;
                self.pqc = Some(signing);
                publish_bytes(&public, &self.pqc_public_key().expect("just set"))?;
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if public.exists() {
                    bail!(
                        "{}: a published PQC audit public key exists without its private key {}; \
                         refusing to generate a new key that would replace it. If the key \
                         change is intended, move the old public key aside (keep it to verify \
                         the older segments) and start again",
                        public.display(),
                        path.display()
                    );
                }
                self.generate_pqc();
                if let Some(dir) = path.parent() {
                    fs::create_dir_all(dir)?;
                    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
                }
                let bytes = self.pqc.as_ref().expect("just generated").to_vec();
                let mut file = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(path)
                    .with_context(|| format!("create {}", path.display()))?;
                file.write_all(&bytes)?;
                file.sync_all()?;
                publish_bytes(&public, &self.pqc_public_key().expect("just generated"))?;
                Ok(())
            }
            Err(e) => Err(e).with_context(|| format!("read {}", path.display())),
        }
    }

    /// `Some` once a PQC key is attached: hybrid mode is on for every batch
    /// `self` seals.
    pub fn pqc_public_key(&self) -> Option<Vec<u8>> {
        self.pqc
            .as_ref()
            .map(|k| k.verifying_key().to_bytes().to_vec())
    }

    pub fn pqc_key_id(&self) -> Option<String> {
        self.pqc_public_key().map(|pk| key_id_bytes(&pk))
    }

    pub fn pqc_sign(&self, message: &[u8]) -> Option<Vec<u8>> {
        self.pqc
            .as_ref()
            .map(|k| k.sign(message).to_bytes().to_vec())
    }
}

/// An existing key must be private to its owner, owned by the user that uses
/// it (root, for the sensor), and in a directory no one else can write:
/// otherwise someone else could have read it, or could swap in their own.
fn check_location(path: &Path) -> Result<()> {
    // SAFETY: geteuid has no preconditions and cannot fail.
    let euid = unsafe { libc::geteuid() };
    let meta = fs::metadata(path).with_context(|| format!("stat {}", path.display()))?;
    let mode = meta.permissions().mode();
    if mode & 0o077 != 0 {
        bail!(
            "{}: audit key is accessible to group or others (mode {:o})",
            path.display(),
            mode & 0o777
        );
    }
    if meta.uid() != euid {
        bail!(
            "{}: audit key is owned by uid {}, not by uid {euid} that uses it",
            path.display(),
            meta.uid()
        );
    }
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    };
    let dmeta = fs::metadata(dir).with_context(|| format!("stat {}", dir.display()))?;
    let dmode = dmeta.permissions().mode();
    if dmeta.uid() != euid || dmode & 0o022 != 0 {
        bail!(
            "{}: the audit key's directory must be owned by uid {euid} and writable by no one \
             else (owner uid {}, mode {:o})",
            dir.display(),
            dmeta.uid(),
            dmode & 0o777
        );
    }
    Ok(())
}

/// `<key>.pub`.
pub fn public_path(key: &Path) -> PathBuf {
    let mut p = key.as_os_str().to_owned();
    p.push(".pub");
    PathBuf::from(p)
}

/// Short identifier of a public key, any length: the first 8 bytes of its
/// SHA-256, hex. The Ed25519 (32-byte) and PQC (32-byte for
/// SLH-DSA-SHA2-128f, coincidentally the same length, but this is not relied
/// on anywhere) public keys share this.
pub fn key_id_bytes(public_key: &[u8]) -> String {
    hex::encode(&Sha256::digest(public_key)[..8])
}

/// Short identifier of an Ed25519 public key.
pub fn key_id(public_key: &[u8; 32]) -> String {
    key_id_bytes(public_key)
}

/// Writes `public_key_bytes` (hex) to `path` unless it is there already;
/// refuses to replace a different one. Shared by the Ed25519 and PQC keys
/// (`AuditKey::publish`, `load_or_create_pqc`).
fn publish_bytes(path: &Path, public_key_bytes: &[u8]) -> Result<()> {
    match fs::read_to_string(path) {
        Ok(existing) => {
            let published = parse_hex(&existing).with_context(|| {
                format!(
                    "{}: published audit public key is unreadable",
                    path.display()
                )
            })?;
            if published != public_key_bytes {
                bail!(
                    "{}: published audit public key {} does not match the private key {}; \
                     refusing to overwrite it. Either the private key or the published key \
                     was replaced: find out which before restoring one of them",
                    path.display(),
                    key_id_bytes(&published),
                    key_id_bytes(public_key_bytes)
                );
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o644)
                .open(path)
                .with_context(|| format!("create {}", path.display()))?;
            file.write_all(format!("{}\n", hex::encode(public_key_bytes)).as_bytes())?;
            file.sync_all()?;
            // The mode given to open() is filtered by the umask.
            fs::set_permissions(path, fs::Permissions::from_mode(0o644))?;
            Ok(())
        }
        Err(e) => Err(e).with_context(|| format!("read {}", path.display())),
    }
}

/// Parses a hex-encoded key or signature of any length, surrounding space
/// ignored.
pub fn parse_hex(text: &str) -> Result<Vec<u8>> {
    hex::decode(text.trim()).context("expected hex")
}

/// Parses a public key file or argument: 64 hex digits, surrounding space ignored.
pub fn parse_public_key(text: &str) -> Result<[u8; 32]> {
    let bytes = parse_hex(text)?;
    bytes
        .as_slice()
        .try_into()
        .ok()
        .context("public key must be 32 bytes")
}

pub fn verify(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    let Ok(key) = VerifyingKey::from_bytes(public_key) else {
        return false;
    };
    key.verify(message, &Signature::from_bytes(signature))
        .is_ok()
}

/// Verifies a PQC (SLH-DSA-SHA2-128f) signature. `public_key` and
/// `signature` must be exactly the lengths that parameter set defines;
/// anything else (truncated, extended, or not actually a valid encoding)
/// fails closed.
pub fn pqc_verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let Ok(key) = slh_dsa::VerifyingKey::<PqcAlg>::try_from(public_key) else {
        return false;
    };
    let Ok(sig) = slh_dsa::Signature::<PqcAlg>::try_from(signature) else {
        return false;
    };
    key.verify(message, &sig).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify() {
        let key = AuditKey::from_seed([7; 32]);
        let sig = key.sign(b"hash");
        assert!(verify(&key.public_key(), b"hash", &sig));
        assert!(!verify(&key.public_key(), b"hasH", &sig));
        assert!(!verify(
            &AuditKey::from_seed([8; 32]).public_key(),
            b"hash",
            &sig
        ));
        assert_eq!(key.key_id().len(), 16);
    }

    #[test]
    fn generated_keys_differ() {
        let a = AuditKey::generate().unwrap();
        let b = AuditKey::generate().unwrap();
        assert_ne!(a.public_key(), b.public_key());
    }

    #[test]
    fn load_or_create_persists_and_refuses_open_permissions() {
        let dir = std::env::temp_dir().join(format!("rk-audit-key-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("audit.key");
        let first = AuditKey::load_or_create(&path).unwrap();
        let again = AuditKey::load_or_create(&path).unwrap();
        assert_eq!(first.public_key(), again.public_key());
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let published = fs::read_to_string(public_path(&path)).unwrap();
        assert_eq!(parse_public_key(&published).unwrap(), first.public_key());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(AuditKey::load_or_create(&path).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn published_public_key_is_never_rewritten() {
        let dir = std::env::temp_dir().join(format!("rk-audit-pub-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("audit.key");
        let first = AuditKey::load_or_create(&path).unwrap();
        let public = public_path(&path);

        // The private key replaced: the published key disagrees, and stays.
        let other = AuditKey::from_seed([3; 32]);
        fs::write(&path, other.signing.to_bytes()).unwrap();
        let err = AuditKey::load_or_create(&path).err().unwrap().to_string();
        assert!(err.contains("does not match the private key"), "{err}");
        let published = parse_public_key(&fs::read_to_string(&public).unwrap()).unwrap();
        assert_eq!(published, first.public_key());

        // The private key removed: no new key replaces the published one.
        fs::remove_file(&path).unwrap();
        let err = AuditKey::load_or_create(&path).err().unwrap().to_string();
        assert!(err.contains("without its private key"), "{err}");
        assert!(!path.exists());

        // Moved aside on purpose: a new key is generated and published.
        fs::rename(&public, dir.join("audit.key.pub.old")).unwrap();
        let new = AuditKey::load_or_create(&path).unwrap();
        let published = parse_public_key(&fs::read_to_string(&public).unwrap()).unwrap();
        assert_eq!(published, new.public_key());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn key_in_a_directory_others_can_write_is_refused() {
        let dir = std::env::temp_dir().join(format!("rk-audit-keydir-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("audit.key");
        AuditKey::load_or_create(&path).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o777)).unwrap();
        let err = AuditKey::load_or_create(&path).err().unwrap().to_string();
        assert!(err.contains("writable by no one else"), "{err}");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(AuditKey::load_or_create(&path).is_ok());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pqc_sign_and_verify() {
        let mut key = AuditKey::from_seed([7; 32]);
        assert!(key.pqc_public_key().is_none(), "not hybrid yet");
        key.generate_pqc();
        let pk = key.pqc_public_key().unwrap();
        let sig = key.pqc_sign(b"hash").unwrap();
        assert!(pqc_verify(&pk, b"hash", &sig));
        assert!(!pqc_verify(&pk, b"hasH", &sig), "tampered message");
        let mut tampered = sig.clone();
        tampered[0] ^= 1;
        assert!(!pqc_verify(&pk, b"hash", &tampered), "tampered signature");
        let mut other = AuditKey::from_seed([8; 32]);
        other.generate_pqc();
        assert!(
            !pqc_verify(&other.pqc_public_key().unwrap(), b"hash", &sig),
            "wrong key"
        );
        assert_eq!(key.pqc_key_id().unwrap().len(), 16);
    }

    #[test]
    fn load_or_create_pqc_persists_and_refuses_open_permissions() {
        let dir = std::env::temp_dir().join(format!("rk-audit-pqckey-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("audit.key.pqc");

        let mut first = AuditKey::from_seed([5; 32]);
        first.load_or_create_pqc(&path).unwrap();
        let pk = first.pqc_public_key().unwrap();

        let mut again = AuditKey::from_seed([5; 32]);
        again.load_or_create_pqc(&path).unwrap();
        assert_eq!(again.pqc_public_key().unwrap(), pk, "reloads the same key");

        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let published = fs::read_to_string(public_path(&path)).unwrap();
        assert_eq!(parse_hex(&published).unwrap(), pk);

        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let mut third = AuditKey::from_seed([5; 32]);
        assert!(third.load_or_create_pqc(&path).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pqc_published_public_key_is_never_rewritten() {
        let dir = std::env::temp_dir().join(format!("rk-audit-pqcpub-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("audit.key.pqc");
        let public = public_path(&path);

        let mut first = AuditKey::from_seed([5; 32]);
        first.load_or_create_pqc(&path).unwrap();
        let first_pk = first.pqc_public_key().unwrap();

        // The private key replaced: the published key disagrees, and stays.
        let mut other = AuditKey::from_seed([6; 32]);
        other.generate_pqc();
        fs::write(&path, other.pqc.as_ref().unwrap().to_vec()).unwrap();
        let mut reload = AuditKey::from_seed([5; 32]);
        let err = reload.load_or_create_pqc(&path).err().unwrap().to_string();
        assert!(err.contains("does not match the private key"), "{err}");
        assert_eq!(
            parse_hex(&fs::read_to_string(&public).unwrap()).unwrap(),
            first_pk
        );

        // The private key removed: no new key replaces the published one.
        fs::remove_file(&path).unwrap();
        let mut reload = AuditKey::from_seed([5; 32]);
        let err = reload.load_or_create_pqc(&path).err().unwrap().to_string();
        assert!(err.contains("without its private key"), "{err}");
        assert!(!path.exists());

        // Moved aside on purpose: a new key is generated and published.
        fs::rename(&public, dir.join("audit.key.pqc.pub.old")).unwrap();
        let mut fresh = AuditKey::from_seed([5; 32]);
        fresh.load_or_create_pqc(&path).unwrap();
        assert_eq!(
            parse_hex(&fs::read_to_string(&public).unwrap()).unwrap(),
            fresh.pqc_public_key().unwrap()
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

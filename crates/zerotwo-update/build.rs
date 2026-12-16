//! Compile-time validator for `APUSDESK_UPDATE_PQ_PUBKEY` (NIST FIPS 204 ML-DSA-65 public key).

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
};

const ML_DSA_65_PK_BYTES: usize = 1952;

fn decode_strict_base64(raw: &str) -> Result<Vec<u8>, String> {
    let compact: String = raw.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if compact.is_empty() {
        return Ok(Vec::new());
    }
    STANDARD
        .decode(&compact)
        .or_else(|_| STANDARD_NO_PAD.decode(&compact))
        .or_else(|_| URL_SAFE.decode(&compact))
        .or_else(|_| URL_SAFE_NO_PAD.decode(&compact))
        .map_err(|e| e.to_string())
}

fn main() {
    println!("cargo:rerun-if-env-changed=APUSDESK_UPDATE_PQ_PUBKEY");
    if let Ok(raw) = std::env::var("APUSDESK_UPDATE_PQ_PUBKEY") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            match decode_strict_base64(trimmed) {
                Ok(bytes) if bytes.len() == ML_DSA_65_PK_BYTES => {
                    let canonical = STANDARD.encode(&bytes);
                    println!("cargo:rustc-env=APUSDESK_COMPILED_PQ_PUBKEY={canonical}");
                }
                Ok(bytes) => {
                    panic!(
                        "APUSDESK_UPDATE_PQ_PUBKEY must decode to {ML_DSA_65_PK_BYTES} bytes \
                         (NIST FIPS 204 ML-DSA-65 public key), but decoded to {} bytes",
                        bytes.len()
                    );
                }
                Err(reason) => {
                    panic!("APUSDESK_UPDATE_PQ_PUBKEY is not valid Base64: {reason}");
                }
            }
        }
    }
}

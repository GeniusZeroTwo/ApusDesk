//! Post-Quantum public-key signature generation & verification using NIST FIPS 204 **ML-DSA-65**.
//!
//! Replaces classical Ed25519 update verification with quantum-resistant lattice signatures
//! (`ML-DSA-65`, NIST Security Category 3, 1952-byte public key, 3309-byte signature, 32-byte seed).

use anyhow::{Result, anyhow, bail, ensure};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
};
use fips204::{
    ml_dsa_65,
    traits::{KeyGen, SerDes, Signer, Verifier},
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub const PQ_SIGNATURE_ALGORITHM: &str = "ml-dsa-65";
pub const ML_DSA_65_PK_LEN: usize = ml_dsa_65::PK_LEN;
pub const ML_DSA_65_SK_LEN: usize = ml_dsa_65::SK_LEN;
pub const ML_DSA_65_SIG_LEN: usize = ml_dsa_65::SIG_LEN;
pub const ML_DSA_65_SEED_LEN: usize = 32;

/// FIPS 204 domain-separation context string (`ctx`) for top-level `latest.json` manifest signatures.
pub const MANIFEST_SIGN_CTX: &[u8] = b"apusdesk-update-manifest-v1";

/// FIPS 204 domain-separation context string (`ctx`) for per-platform binary asset signatures.
pub const ASSET_SIGN_CTX: &[u8] = b"apusdesk-update-asset-v1";

/// Optional hardcoded NIST FIPS 204 ML-DSA-65 public key (Base64, 1952 raw bytes).
///
/// In CI (`release.yml`), `APUSDESK_UPDATE_PQ_PUBKEY` is automatically derived at build time from
/// `secrets.APUSDESK_UPDATE_SIGNING_KEY` (or `vars.APUSDESK_UPDATE_PQ_PUBKEY`) via `build.rs`.
/// For local builds without env vars, paste the Base64 public key printed by:
/// `cargo run -p zerotwo-update --bin apusdesk-signer --no-default-features -- keygen`
pub const BUILTIN_UPDATE_PQ_PUBKEY_B64: &str = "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";

/// Return the compiled-in ML-DSA-65 update verification public key (Base64), if configured.
///
/// Resolution priority:
/// 1. Compile-time `APUSDESK_UPDATE_PQ_PUBKEY` validated by `build.rs`
/// 2. `BUILTIN_UPDATE_PQ_PUBKEY_B64` constant in source
pub fn embedded_pq_pubkey_b64() -> Option<&'static str> {
    if let Some(env_pk) = option_env!("APUSDESK_COMPILED_PQ_PUBKEY") {
        let trimmed = env_pk.trim();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }
    let builtin = BUILTIN_UPDATE_PQ_PUBKEY_B64.trim();
    if !builtin.is_empty() {
        Some(builtin)
    } else {
        None
    }
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

pub fn hex_encode_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex_encode_lower(&sha256_bytes(data))
}

pub fn decode_hex_32(hex_str: &str) -> Result<[u8; 32]> {
    let trimmed = hex_str.trim();
    ensure!(
        trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()),
        "SHA-256 / 种子必须是 64 位十六进制字符串"
    );
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let byte_str = &trimmed[i * 2..i * 2 + 2];
        *slot = u8::from_str_radix(byte_str, 16)
            .map_err(|_| anyhow!("无效的十六进制字节: {byte_str}"))?;
    }
    Ok(out)
}

/// Constant-time byte equality check for digests and public-key fingerprints.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn decode_flexible_base64(raw: &str) -> Result<Vec<u8>> {
    let compact: String = raw.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    ensure!(!compact.is_empty(), "Base64 内容为空");
    STANDARD
        .decode(&compact)
        .or_else(|_| STANDARD_NO_PAD.decode(&compact))
        .or_else(|_| URL_SAFE.decode(&compact))
        .or_else(|_| URL_SAFE_NO_PAD.decode(&compact))
        .map_err(|e| anyhow!("Base64 解码失败: {e}"))
}

/// SHA-256 hex fingerprint (64 lowercase hex chars) of the raw 1952-byte ML-DSA-65 public key.
pub fn pq_pubkey_fingerprint_hex(pk_bytes: &[u8]) -> String {
    sha256_hex(pk_bytes)
}

/// Newly generated ML-DSA-65 keypair bundle for CLI `keygen`.
pub struct GeneratedPqKeyMaterial {
    /// 32-byte FIPS 204 keygen seed `xi` encoded as 64 lowercase hex chars (zeroized on drop).
    pub seed_hex: Zeroizing<String>,
    /// 1952-byte ML-DSA-65 public key encoded as standard Base64.
    pub public_key_b64: String,
    /// 64-char SHA-256 hex fingerprint of the public key.
    pub public_key_fingerprint: String,
}

/// Generate a fresh CSPRNG-backed NIST FIPS 204 ML-DSA-65 keypair from a 32-byte OS random seed.
pub fn generate_pq_keypair() -> Result<GeneratedPqKeyMaterial> {
    let mut seed = Zeroizing::new([0u8; ML_DSA_65_SEED_LEN]);
    rand_os_fill(&mut *seed)?;
    let (pk, _sk) = ml_dsa_65::KG::keygen_from_seed(&seed);
    let pk_bytes = pk.into_bytes();
    let public_key_b64 = STANDARD.encode(pk_bytes);
    let public_key_fingerprint = pq_pubkey_fingerprint_hex(&pk_bytes);
    let seed_hex = Zeroizing::new(hex_encode_lower(&*seed));
    Ok(GeneratedPqKeyMaterial {
        seed_hex,
        public_key_b64,
        public_key_fingerprint,
    })
}

fn rand_os_fill(buf: &mut [u8]) -> Result<()> {
    fill_csprng_bytes(buf)
}

#[cfg(unix)]
fn fill_csprng_bytes(buf: &mut [u8]) -> Result<()> {
    use std::io::Read as _;
    let mut f = std::fs::File::open("/dev/urandom")
        .map_err(|e| anyhow!("无法打开系统随机数设备 /dev/urandom: {e}"))?;
    f.read_exact(buf)
        .map_err(|e| anyhow!("读取系统密码学随机数失败: {e}"))?;
    Ok(())
}

#[cfg(windows)]
fn fill_csprng_bytes(buf: &mut [u8]) -> Result<()> {
    // Use Windows BCryptGenRandom via `SystemFunction036` (RtlGenRandom) or `BCryptGenRandom`
    #[link(name = "bcrypt")]
    unsafe extern "system" {
        fn BCryptGenRandom(
            h_algorithm: *mut core::ffi::c_void,
            pb_buffer: *mut u8,
            cb_buffer: u32,
            dw_flags: u32,
        ) -> i32;
    }
    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
    let len = u32::try_from(buf.len()).map_err(|_| anyhow!("CSPRNG buffer too large"))?;
    let status = unsafe {
        BCryptGenRandom(
            core::ptr::null_mut(),
            buf.as_mut_ptr(),
            len,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    ensure!(
        status == 0,
        "Windows BCryptGenRandom 失败 (NTSTATUS=0x{status:08x})"
    );
    Ok(())
}

/// Parse an ML-DSA-65 signing key from:
/// - 64-char hex string (32-byte FIPS 204 seed `xi`), OR
/// - Base64 string decoding to 32 bytes (FIPS 204 seed `xi`), OR
/// - Base64 string decoding to 4032 bytes (expanded ML-DSA-65 secret key).
pub fn parse_pq_signing_key(raw: &str) -> Result<(ml_dsa_65::PublicKey, ml_dsa_65::PrivateKey)> {
    let clean = Zeroizing::new(
        raw.chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect::<String>(),
    );
    ensure!(
        !clean.is_empty(),
        "未提供后量子签名私钥 (APUSDESK_UPDATE_SIGNING_KEY 为空)"
    );

    if clean.len() == 64 && clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut seed = Zeroizing::new([0u8; ML_DSA_65_SEED_LEN]);
        for (i, slot) in seed.iter_mut().enumerate() {
            *slot = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16)
                .map_err(|_| anyhow!("无效的十六进制私钥种子"))?;
        }
        return Ok(ml_dsa_65::KG::keygen_from_seed(&seed));
    }

    let decoded = Zeroizing::new(decode_flexible_base64(&clean).map_err(|_| {
        anyhow!(
            "无效的 ML-DSA-65 私钥格式：请提供 64 位十六进制种子 (32 字节) 或 Base64 编码的种子/扩展私钥"
        )
    })?);

    match decoded.len() {
        ML_DSA_65_SEED_LEN => {
            let mut seed = Zeroizing::new([0u8; ML_DSA_65_SEED_LEN]);
            seed.copy_from_slice(&decoded);
            Ok(ml_dsa_65::KG::keygen_from_seed(&seed))
        }
        ML_DSA_65_SK_LEN => {
            let mut sk_bytes = Zeroizing::new([0u8; ML_DSA_65_SK_LEN]);
            sk_bytes.copy_from_slice(&decoded);
            let sk = ml_dsa_65::PrivateKey::try_from_bytes(*sk_bytes)
                .map_err(|e| anyhow!("ML-DSA-65 扩展私钥反序列化校验失败: {e}"))?;
            let pk = sk.get_public_key();
            Ok((pk, sk))
        }
        other => bail!(
            "ML-DSA-65 私钥长度错误：期望 32 字节种子或 {ML_DSA_65_SK_LEN} 字节扩展私钥，实际为 {other} 字节"
        ),
    }
}

/// Parse and validate a Base64-encoded 1952-byte NIST FIPS 204 ML-DSA-65 public key.
///
/// Fails closed if `raw_b64` is empty or does not decode to `ML_DSA_65_PK_LEN` (1952) bytes.
pub fn parse_pq_public_key(
    raw_b64: &str,
) -> Result<(ml_dsa_65::PublicKey, [u8; ML_DSA_65_PK_LEN])> {
    let trimmed = raw_b64.trim();
    ensure!(
        !trimmed.is_empty(),
        "当前构建未嵌入后量子更新公钥 (APUSDESK_UPDATE_PQ_PUBKEY)，已拒绝校验未授权更新包"
    );
    let bytes = decode_flexible_base64(trimmed)
        .map_err(|e| anyhow!("后量子公钥 Base64 解码失败: {e}"))?;
    ensure!(
        bytes.len() == ML_DSA_65_PK_LEN,
        "ML-DSA-65 公钥长度不匹配：期望 {ML_DSA_65_PK_LEN} 字节，实际 {} 字节",
        bytes.len()
    );
    let mut arr = [0u8; ML_DSA_65_PK_LEN];
    arr.copy_from_slice(&bytes);
    let pk = ml_dsa_65::PublicKey::try_from_bytes(arr)
        .map_err(|e| anyhow!("ML-DSA-65 公钥解析失败: {e}"))?;
    Ok((pk, arr))
}

/// Encode an `ml_dsa_65::PublicKey` to standard Base64 and return `(base64, fingerprint_hex)`.
pub fn encode_pq_public_key(pk: ml_dsa_65::PublicKey) -> (String, String) {
    let bytes = pk.into_bytes();
    let fp = pq_pubkey_fingerprint_hex(&bytes);
    let b64 = STANDARD.encode(bytes);
    (b64, fp)
}

/// Sign `transcript` using NIST FIPS 204 `ML-DSA-65` with domain-separation context `ctx`.
pub fn sign_transcript(sk: &ml_dsa_65::PrivateKey, transcript: &[u8], ctx: &[u8]) -> Result<String> {
    let sig = sk
        .try_sign(transcript, ctx)
        .map_err(|e| anyhow!("ML-DSA-65 后量子签名失败: {e}"))?;
    Ok(STANDARD.encode(sig))
}

/// Verify an `ML-DSA-65` Base64 signature over `transcript` with domain-separation context `ctx`.
pub fn verify_transcript(
    pk: &ml_dsa_65::PublicKey,
    transcript: &[u8],
    signature_b64: &str,
    ctx: &[u8],
) -> Result<()> {
    let sig_vec = decode_flexible_base64(signature_b64)
        .map_err(|e| anyhow!("ML-DSA-65 签名 Base64 格式无效: {e}"))?;
    ensure!(
        sig_vec.len() == ML_DSA_65_SIG_LEN,
        "ML-DSA-65 签名长度无效：期望 {ML_DSA_65_SIG_LEN} 字节，实际 {} 字节",
        sig_vec.len()
    );
    let mut sig = [0u8; ML_DSA_65_SIG_LEN];
    sig.copy_from_slice(&sig_vec);
    ensure!(
        pk.verify(transcript, &sig, ctx),
        "ML-DSA-65 后量子数字签名校验失败（清单或更新包可能被篡改，或签名密钥不匹配）"
    );
    Ok(())
}

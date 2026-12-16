//! `zerotwo-update`: Post-Quantum (NIST FIPS 204 ML-DSA-65) signed binary hot-updater
//! with direct GitHub Releases downloads, optional preferred CNAME mirror,
//! `https://dl.alienware.eu.org` gateway fallback, anti-downgrade /
//! anti-rollback enforcement, and atomic cross-platform self-replacement (macOS `.app` & Windows `.exe`).

pub mod crypto;
pub mod manifest;
pub mod url_guard;

#[cfg(feature = "client")]
pub mod client;
#[cfg(feature = "installer")]
pub mod installer;

pub use crypto::{
    ASSET_SIGN_CTX, BUILTIN_UPDATE_PQ_PUBKEY_B64, GeneratedPqKeyMaterial, MANIFEST_SIGN_CTX,
    ML_DSA_65_PK_LEN, ML_DSA_65_SEED_LEN, ML_DSA_65_SIG_LEN, ML_DSA_65_SK_LEN,
    PQ_SIGNATURE_ALGORITHM, constant_time_eq, decode_hex_32, embedded_pq_pubkey_b64,
    encode_pq_public_key, generate_pq_keypair, hex_encode_lower, parse_pq_public_key,
    parse_pq_signing_key, pq_pubkey_fingerprint_hex, sha256_bytes, sha256_hex, sign_transcript,
    verify_transcript,
};
pub use manifest::{
    CLOUDFLARE_PAGES_MAX_ASSET_BYTES, CURRENT_MANIFEST_SCHEMA_VERSION, DEFAULT_GITHUB_REPO,
    DEFAULT_R2_UPDATE_BASE_URL, DEFAULT_UPDATE_BASE_URL, MAX_ASSET_URLS, MAX_MANIFEST_BYTES,
    MAX_PACKAGE_BYTES, PlatformUpdateAsset, UnsignedAssetInput, UpdateManifest, VersionDisposition,
    build_asset_transcript, build_manifest_transcript, current_platform_key,
    ensure_strict_upgrade_allowed, evaluate_version_upgrade, parse_normalized_semver,
    validate_artifact_filename, validate_platform_key,
};
pub use url_guard::{
    is_forbidden_ip, normalize_base_url_with_test_flag, normalize_https_base_url, url_host_label,
    validate_download_url, validate_redirect_target_url,
};

#[cfg(feature = "client")]
pub use client::{
    HotUpdateClient, PersistedUpdateSettings, PersistedUpdateState, UpdateCheckError,
    UpdateCheckErrorKind, UpdateCheckReport, UpdateClientConfig, UpdateProgressEvent,
    VerifiedPendingUpdate, load_update_settings_in, load_update_state_in, save_update_settings_in,
    save_update_state_in,
};
#[cfg(feature = "installer")]
pub use installer::{
    APPLY_ELEVATED_UPDATE_FLAG, APPLY_ELEVATED_UPDATE_PREFIX, MAX_ARCHIVE_ENTRIES,
    MAX_EXTRACTED_BYTES, StagedSwapRollback, WAIT_FOR_APUSDESK_PREFIX,
    apply_verified_update_and_spawn, atomic_swap_windows_exe_in_place, cleanup_stale_update_files,
    cleanup_stale_update_files_for_paths, default_update_config_dir, extract_macos_app_tar_gz,
    extract_windows_exe_from_package, find_enclosing_macos_app_bundle,
    is_install_dir_permission_denied, is_pid_alive, stage_and_swap_macos_target,
    verify_pe_executable, wait_for_previous_instance,
};
#[cfg(all(feature = "installer", windows))]
pub use installer::run_elevated_windows_update_helper;

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use fips204::traits::SerDes as _;

    #[test]
    fn ml_dsa_65_keygen_seed_expanded_sk_sign_verify_and_tamper_rejection() {
        let key_mat = generate_pq_keypair().expect("generate ML-DSA-65 keypair");
        let (pk1, sk1) = parse_pq_signing_key(&key_mat.seed_hex).expect("parse 64-hex seed");
        let (pk1_b64, fp1) = encode_pq_public_key(pk1);
        assert_eq!(pk1_b64, key_mat.public_key_b64);
        assert_eq!(fp1, key_mat.public_key_fingerprint);

        // Also test Base64 32-byte seed and Base64 4032-byte expanded SK formats
        let seed_raw = decode_hex_32(&key_mat.seed_hex).unwrap();
        let seed_b64 = STANDARD.encode(seed_raw);
        let (pk2, _) = parse_pq_signing_key(&seed_b64).expect("parse base64 32-byte seed");
        assert_eq!(encode_pq_public_key(pk2).0, key_mat.public_key_b64);

        let expanded_sk_b64 = STANDARD.encode(sk1.clone().into_bytes());
        let (pk3, sk3) =
            parse_pq_signing_key(&expanded_sk_b64).expect("parse 4032-byte expanded SK");
        assert_eq!(encode_pq_public_key(pk3).0, key_mat.public_key_b64);

        // Sign & verify with domain separation context
        let msg = b"ApusDesk-0.8.1-macos-arm64.app.tar.gz";
        let sig = sign_transcript(&sk3, msg, ASSET_SIGN_CTX).expect("ML-DSA-65 sign");
        let (parsed_pk, _) = parse_pq_public_key(&key_mat.public_key_b64).unwrap();
        verify_transcript(&parsed_pk, msg, &sig, ASSET_SIGN_CTX).expect("valid ML-DSA-65 verify");

        // Wrong domain-separation context MUST fail
        assert!(verify_transcript(&parsed_pk, msg, &sig, MANIFEST_SIGN_CTX).is_err());

        // Single-bit message tamper MUST fail
        let mut bad_msg = msg.to_vec();
        bad_msg[0] ^= 0x01;
        assert!(verify_transcript(&parsed_pk, &bad_msg, &sig, ASSET_SIGN_CTX).is_err());

        // Different public key MUST fail
        let other = generate_pq_keypair().unwrap();
        let (other_pk, _) = parse_pq_public_key(&other.public_key_b64).unwrap();
        assert!(verify_transcript(&other_pk, msg, &sig, ASSET_SIGN_CTX).is_err());

        // Empty public key MUST fail closed
        assert!(parse_pq_public_key("").is_err());
        assert!(parse_pq_public_key("   ").is_err());
    }

    #[test]
    fn manifest_and_asset_transcripts_block_cross_platform_swap_and_tampering() {
        let mat = generate_pq_keypair().unwrap();
        let (pk, sk) = parse_pq_signing_key(&mat.seed_hex).unwrap();

        let mac_payload = b"fake-macos-tar-gz-bytes";
        let win_payload = b"fake-windows-zip-bytes";
        let mac_sha = sha256_hex(mac_payload);
        let win_sha = sha256_hex(win_payload);

        let manifest = UpdateManifest::sign_new(
            "v0.8.1",
            "2026-12-16T06:00:00Z".into(),
            "新增国内 Cloudflare Pages 免绑卡直连后量子热更新".into(),
            vec![
                UnsignedAssetInput {
                    platform: "macos-arm64".into(),
                    artifact: "ApusDesk-0.8.1-macos-arm64.app.tar.gz".into(),
                    urls: vec![
                        "https://dl.alienware.eu.org/releases/v0.8.1/ApusDesk-0.8.1-macos-arm64.app.tar.gz".into(),
                        "https://github.com/GeniusZeroTwo/ApusDesk/releases/download/v0.8.1/ApusDesk-0.8.1-macos-arm64.app.tar.gz".into(),
                    ],
                    sha256: mac_sha,
                    size: mac_payload.len() as u64,
                },
                UnsignedAssetInput {
                    platform: "windows-x64".into(),
                    artifact: "ApusDesk-0.8.1-windows-x64.zip".into(),
                    urls: vec![
                        "https://dl.alienware.eu.org/releases/v0.8.1/ApusDesk-0.8.1-windows-x64.zip".into(),
                    ],
                    sha256: win_sha,
                    size: win_payload.len() as u64,
                },
            ],
            pk,
            &sk,
            false,
        )
        .expect("sign_new succeeds");

        assert_eq!(manifest.version, "0.8.1");
        let ver = manifest
            .verify(&mat.public_key_b64, false)
            .expect("manifest verify succeeds");
        assert_eq!(ver.to_string(), "0.8.1");

        // Verify exact downloaded bytes for macOS succeeds, but feeding Windows bytes for macOS fails!
        manifest
            .verify_downloaded_asset_bytes(
                "macos-arm64",
                mac_payload.len() as u64,
                &sha256_bytes(mac_payload),
                &mat.public_key_b64,
            )
            .expect("macOS asset bytes valid");
        assert!(
            manifest
                .verify_downloaded_asset_bytes(
                    "macos-arm64",
                    win_payload.len() as u64,
                    &sha256_bytes(win_payload),
                    &mat.public_key_b64,
                )
                .is_err()
        );

        // Tampering release notes (e.g. phishing link injection) MUST fail manifest signature
        let mut tampered_notes = manifest.clone();
        tampered_notes.notes.push_str(" https://evil.example");
        assert!(tampered_notes.verify(&mat.public_key_b64, false).is_err());

        // Tampering or injecting asset download URLs (e.g. untrusted mirror rewriting `urls` to
        // attacker tracker/tarpit hosts) MUST fail ML-DSA-65 manifest signature verification!
        let mut tampered_urls = manifest.clone();
        tampered_urls
            .platforms
            .get_mut("macos-arm64")
            .unwrap()
            .urls[0] =
            "https://evil-mirror.example.com/releases/v0.8.1/ApusDesk-0.8.1-macos-arm64.app.tar.gz"
                .into();
        assert!(tampered_urls.verify(&mat.public_key_b64, false).is_err());

        let mut appended_url = manifest.clone();
        appended_url
            .platforms
            .get_mut("windows-x64")
            .unwrap()
            .urls
            .push("https://extra-tracker.example.com/ApusDesk-0.8.1-windows-x64.zip".into());
        assert!(appended_url.verify(&mat.public_key_b64, false).is_err());

        // Excessive URL count (> MAX_ASSET_URLS) MUST be rejected at sign & verify time
        let (pk_many, _) = parse_pq_signing_key(&mat.seed_hex).unwrap();
        let too_many_urls: Vec<String> = (0..=MAX_ASSET_URLS)
            .map(|idx| format!("https://dl.alienware.eu.org/m{idx}/pkg.zip"))
            .collect();
        assert!(
            UpdateManifest::sign_new(
                "0.8.2",
                "2026-12-16T06:00:00Z".into(),
                "too many urls".into(),
                vec![UnsignedAssetInput {
                    platform: "windows-x64".into(),
                    artifact: "pkg.zip".into(),
                    urls: too_many_urls,
                    sha256: sha256_hex(b"abc"),
                    size: 3,
                }],
                pk_many,
                &sk,
                false,
            )
            .is_err()
        );

        // Swapping valid Windows asset entry into macos-arm64 slot MUST fail per-asset signature
        let mut swapped = manifest.clone();
        let win_entry = swapped.platforms.get("windows-x64").unwrap().clone();
        swapped.platforms.insert("macos-arm64".into(), win_entry);
        assert!(swapped.verify(&mat.public_key_b64, false).is_err());

        // Path traversal in artifact filename MUST be rejected
        let (pk_again, _) = parse_pq_signing_key(&mat.seed_hex).unwrap();
        assert!(
            UpdateManifest::sign_new(
                "0.8.2",
                "2026-12-16T06:00:00Z".into(),
                "bad".into(),
                vec![UnsignedAssetInput {
                    platform: "windows-x64".into(),
                    artifact: "../evil.exe".into(),
                    urls: vec!["https://dl.alienware.eu.org/evil.exe".into()],
                    sha256: sha256_hex(b"abc"),
                    size: 3,
                }],
                pk_again,
                &sk,
                false,
            )
            .is_err()
        );
    }

    #[test]
    fn semver_anti_downgrade_and_anti_rollback_rules() {
        let v080 = semver::Version::parse("0.8.0").unwrap();
        let v081 = semver::Version::parse("0.8.1").unwrap();
        let v082 = semver::Version::parse("0.8.2").unwrap();
        let v079 = semver::Version::parse("0.7.9").unwrap();

        // Normal upgrade 0.8.0 -> 0.8.1
        assert_eq!(
            evaluate_version_upgrade("0.8.0", Some("0.8.0"), &v081).unwrap(),
            VersionDisposition::UpdateAvailable(v081.clone())
        );
        ensure_strict_upgrade_allowed("0.8.0", Some("0.8.0"), &v081).unwrap();

        // Same version -> UpToDate, not installable
        assert_eq!(
            evaluate_version_upgrade("0.8.0", None, &v080).unwrap(),
            VersionDisposition::UpToDate(v080.clone())
        );
        assert!(ensure_strict_upgrade_allowed("0.8.0", None, &v080).is_err());

        // Older remote version -> CurrentIsNewer, strictly blocked for installation
        assert_eq!(
            evaluate_version_upgrade("0.8.0", None, &v079).unwrap(),
            VersionDisposition::CurrentIsNewer {
                current: v080,
                remote: v079.clone(),
            }
        );
        assert!(ensure_strict_upgrade_allowed("0.8.0", None, &v079).is_err());

        // Rollback attack: client on 0.8.0 already verified v0.8.2 earlier, attacker replays v0.8.1!
        assert!(evaluate_version_upgrade("0.8.0", Some("0.8.2"), &v081).is_err());
        assert!(ensure_strict_upgrade_allowed("0.8.0", Some("0.8.2"), &v081).is_err());
        // Whereas v0.8.2 itself remains allowed
        ensure_strict_upgrade_allowed("0.8.0", Some("0.8.2"), &v082).unwrap();
    }

    #[test]
    fn url_guard_blocks_ssrf_http_credentials_and_accepts_valid_pages_domains() {
        assert_eq!(
            normalize_https_base_url("  https://DL.alienware.eu.org/  ").unwrap(),
            "https://dl.alienware.eu.org"
        );
        assert_eq!(
            normalize_https_base_url("HTTPS://DL.alienware.eu.org/").unwrap(),
            "https://dl.alienware.eu.org"
        );
        assert_eq!(
            normalize_https_base_url("https://cdn.example.com/apusdesk/").unwrap(),
            "https://cdn.example.com/apusdesk"
        );

        for bad in [
            "http://dl.alienware.eu.org",
            "https://user:pass@dl.alienware.eu.org",
            "https://127.0.0.1",
            "https://localhost",
            "https://169.254.169.254",
            "https://192.168.1.1",
            "https://10.0.0.1",
            "https://100.64.0.5",
            "https://[::1]",
            "https://[fe80::1]",
            "https://[fd7a:115c:a1e0::1]",
            "https://dl.alienware.eu.org?token=abc",
            "https://dl.alienware.eu.org#frag",
            "https://dl.alienware.eu.org/../etc",
            "https://intranet.local",
        ] {
            assert!(
                normalize_https_base_url(bad).is_err(),
                "expected `{bad}` to be rejected"
            );
        }
    }

    #[cfg(feature = "client")]
    #[tokio::test]
    async fn multi_source_fallback_pq_verification_anti_poisoning_and_size_cap() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let trusted_keys = generate_pq_keypair().unwrap();
        let (pk, sk) = parse_pq_signing_key(&trusted_keys.seed_hex).unwrap();
        let attacker_keys = generate_pq_keypair().unwrap();
        let (att_pk, att_sk) = parse_pq_signing_key(&attacker_keys.seed_hex).unwrap();

        // Build a valid PE-like payload (>= 4096 bytes with MZ header)
        let mut fake_pkg = vec![0u8; 8192];
        fake_pkg[0] = b'M';
        fake_pkg[1] = b'Z';
        fake_pkg[60..64].copy_from_slice(&128u32.to_le_bytes());
        let pkg_sha = sha256_hex(&fake_pkg);

        // Spawn Server A (broken / poisoned mirror: serves v999.0.0 signed by WRONG key, and corrupt binary!)
        let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_a = listener_a.local_addr().unwrap();
        // Spawn Server B (legitimate fallback mirror serving valid v0.8.1 + valid binary)
        let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_b = listener_b.local_addr().unwrap();

        let platform = current_platform_key().unwrap_or("macos-arm64").to_string();
        let artifact = "ApusDesk-0.8.1-test.bin".to_string();

        let evil_manifest = UpdateManifest::sign_new(
            "999.0.0",
            "2026-12-16T06:00:00Z".into(),
            "poison attempt".into(),
            vec![UnsignedAssetInput {
                platform: platform.clone(),
                artifact: artifact.clone(),
                urls: vec![format!("http://{addr_a}/releases/v999.0.0/{artifact}")],
                sha256: pkg_sha.clone(),
                size: fake_pkg.len() as u64,
            }],
            att_pk,
            &att_sk,
            true,
        )
        .unwrap();
        let evil_json = serde_json::to_vec(&evil_manifest).unwrap();

        let good_manifest = UpdateManifest::sign_new(
            "0.8.1",
            "2026-12-16T06:00:00Z".into(),
            "正式热更新包".into(),
            vec![UnsignedAssetInput {
                platform: platform.clone(),
                artifact: artifact.clone(),
                urls: vec![
                    // URL 1 on Server A returns tampered bytes -> client must reject & fail over to Server B!
                    format!("http://{addr_a}/releases/v0.8.1/{artifact}"),
                    format!("http://{addr_b}/releases/v0.8.1/{artifact}"),
                ],
                sha256: pkg_sha,
                size: fake_pkg.len() as u64,
            }],
            pk,
            &sk,
            true,
        )
        .unwrap();
        let good_json = serde_json::to_vec(&good_manifest).unwrap();

        let srv_a = tokio::spawn(async move {
            for _ in 0..4 {
                let Ok((mut sock, _)) = listener_a.accept().await else {
                    break;
                };
                let mut req_buf = [0u8; 1024];
                let n = sock.read(&mut req_buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&req_buf[..n]);
                let body: Vec<u8> = if req.contains("GET /latest.json") {
                    evil_json.clone()
                } else {
                    // Corrupt binary of exact same length (1 bit flipped)
                    let mut bad = vec![0xEE; 8192];
                    bad[0] = b'M';
                    bad
                };
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(hdr.as_bytes()).await;
                let _ = sock.write_all(&body).await;
            }
        });

        let good_pkg_copy = fake_pkg.clone();
        let srv_b = tokio::spawn(async move {
            for _ in 0..4 {
                let Ok((mut sock, _)) = listener_b.accept().await else {
                    break;
                };
                let mut req_buf = [0u8; 1024];
                let n = sock.read(&mut req_buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&req_buf[..n]);
                let body: &[u8] = if req.contains("GET /latest.json") {
                    &good_json
                } else {
                    &good_pkg_copy
                };
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(hdr.as_bytes()).await;
                let _ = sock.write_all(body).await;
            }
        });

        let temp_cfg = tempfile::tempdir().unwrap();
        let cfg = UpdateClientConfig {
            current_version: "0.8.0".into(),
            platform_key: platform,
            trusted_pubkey_b64: trusted_keys.public_key_b64.clone(),
            primary_base_url: format!("http://{addr_b}"),
            custom_mirror_base_url: Some(format!("http://{addr_a}")),
            github_repo: None,
            config_dir: temp_cfg.path().to_path_buf(),
            connect_timeout: std::time::Duration::from_secs(3),
            read_timeout: std::time::Duration::from_secs(5),
            allow_loopback_http_for_test: true,
        };

        let client = HotUpdateClient::new(cfg).unwrap();
        let (report, pending) = client
            .check_for_updates()
            .await
            .expect("must reject evil Server A v999.0.0 without poisoning state and fall back to Server B v0.8.1");
        assert!(report.update_available);
        assert_eq!(report.latest_version, "0.8.1");
        assert_eq!(
            load_update_state_in(temp_cfg.path())
                .highest_seen_version
                .as_deref(),
            Some("0.8.1"),
            "evil v999.0.0 must NOT poison highest_seen_version"
        );

        let stage_dir = temp_cfg.path().join("stage");
        let mut saw_progress = false;
        let (downloaded_file, winning_host) = client
            .download_verified_asset(&pending.unwrap(), &stage_dir, |ev| {
                if ev.phase == "downloading" || ev.phase == "verifying" {
                    saw_progress = true;
                }
            })
            .await
            .expect("must reject corrupt Server A binary and succeed via Server B");
        assert!(saw_progress);
        assert_eq!(winning_host, addr_b.to_string());
        assert_eq!(std::fs::read(&downloaded_file).unwrap(), fake_pkg);

        srv_a.abort();
        srv_b.abort();
    }

    #[cfg(feature = "installer")]
    #[test]
    fn archive_extraction_blocks_tar_slip_symlink_escape_zip_slip_and_swaps_atomically() {
        use std::io::Write as _;

        let tmp = tempfile::tempdir().unwrap();

        // 1. Build a malicious `.app.tar.gz` with a symlink escaping `ApusDesk.app` (`../../../etc/passwd`)
        let evil_tar_gz = tmp.path().join("evil-symlink.app.tar.gz");
        {
            let f = std::fs::File::create(&evil_tar_gz).unwrap();
            let enc = flate2::write::GzEncoder::new(f, flate2::Compression::fast());
            let mut builder = tar::Builder::new(enc);
            let mut hdr = tar::Header::new_gnu();
            hdr.set_entry_type(tar::EntryType::Symlink);
            hdr.set_size(0);
            hdr.set_cksum();
            builder
                .append_link(
                    &mut hdr,
                    "ApusDesk.app/Contents/Resources/escape",
                    "../../../../etc/passwd",
                )
                .unwrap();
            builder.into_inner().unwrap().finish().unwrap();
        }
        assert!(
            extract_macos_app_tar_gz(&evil_tar_gz, &tmp.path().join("out_evil")).is_err(),
            "symlink escaping ApusDesk.app must be blocked"
        );

        // 2. Build a valid `.app.tar.gz` with a valid 64-bit Mach-O magic header and test atomic `.app` bundle swap!
        let valid_tar_gz = tmp.path().join("valid.app.tar.gz");
        let mut fake_macho = vec![0x90u8; 6000];
        fake_macho[0..4].copy_from_slice(&[0xCF, 0xFA, 0xED, 0xFE]); // MH_MAGIC_64
        {
            let f = std::fs::File::create(&valid_tar_gz).unwrap();
            let enc = flate2::write::GzEncoder::new(f, flate2::Compression::fast());
            let mut builder = tar::Builder::new(enc);

            let plist = b"<plist><dict><key>CFBundleVersion</key><string>0.8.1</string></dict></plist>";
            let mut h1 = tar::Header::new_gnu();
            h1.set_size(plist.len() as u64);
            h1.set_mode(0o644);
            h1.set_cksum();
            builder
                .append_data(&mut h1, "ApusDesk.app/Contents/Info.plist", &plist[..])
                .unwrap();

            let mut h2 = tar::Header::new_gnu();
            h2.set_size(fake_macho.len() as u64);
            h2.set_mode(0o755);
            h2.set_cksum();
            builder
                .append_data(
                    &mut h2,
                    "ApusDesk.app/Contents/MacOS/ApusDesk",
                    &fake_macho[..],
                )
                .unwrap();

            builder.into_inner().unwrap().finish().unwrap();
        }

        // Simulate existing installed `/Applications`-like `ApusDesk.app`
        let apps_dir = tmp.path().join("Applications");
        let old_bin = apps_dir
            .join("ApusDesk.app")
            .join("Contents")
            .join("MacOS")
            .join("ApusDesk");
        std::fs::create_dir_all(old_bin.parent().unwrap()).unwrap();
        std::fs::write(&old_bin, b"old-v0.8.0-binary").unwrap();

        // First test automatic rollback when guard is dropped uncommitted
        {
            let (relaunch_path, guard) = stage_and_swap_macos_target(&valid_tar_gz, &old_bin).unwrap();
            assert_eq!(std::fs::read(&relaunch_path).unwrap(), fake_macho);
            guard.rollback();
        }
        assert_eq!(
            std::fs::read(&old_bin).unwrap(),
            b"old-v0.8.0-binary",
            "rollback must restore original ApusDesk.app intact"
        );

        // Next test committed swap
        {
            let (relaunch_path, guard) = stage_and_swap_macos_target(&valid_tar_gz, &old_bin).unwrap();
            guard.commit_and_cleanup();
            assert_eq!(std::fs::read(&relaunch_path).unwrap(), fake_macho);
        }

        // 3. Build a valid Windows `.zip` containing `ApusDesk.exe` (with PE `MZ` + `PE\0\0` headers) and test atomic `.exe` swap!
        let win_zip = tmp.path().join("ApusDesk-0.8.1-windows-x64.zip");
        let mut fake_pe = vec![0u8; 6000];
        fake_pe[0..2].copy_from_slice(b"MZ");
        fake_pe[60..64].copy_from_slice(&128u32.to_le_bytes());
        fake_pe[128..132].copy_from_slice(b"PE\0\0");
        {
            let f = std::fs::File::create(&win_zip).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            zw.start_file("ApusDesk.exe", opts).unwrap();
            zw.write_all(&fake_pe).unwrap();
            zw.finish().unwrap();
        }

        let win_dir = tmp.path().join("WinPortable");
        std::fs::create_dir_all(&win_dir).unwrap();
        let target_exe = win_dir.join("ApusDesk.exe");
        std::fs::write(&target_exe, b"old-win-exe").unwrap();

        let old_exe_backup =
            atomic_swap_windows_exe_in_place(&win_zip, "ApusDesk-0.8.1-windows-x64.zip", &target_exe)
                .unwrap();
        assert_eq!(std::fs::read(&target_exe).unwrap(), fake_pe);
        assert_eq!(std::fs::read(&old_exe_backup).unwrap(), b"old-win-exe");

        // 4. Reject read-only /Volumes DMG execution path on macOS
        let dmg_mount_exe = std::path::Path::new("/Volumes/ApusDesk 0.8.0/ApusDesk.app/Contents/MacOS/ApusDesk");
        assert!(stage_and_swap_macos_target(&valid_tar_gz, dmg_mount_exe).is_err());

        // 5. Reject Zip-Slip (`../../ApusDesk.exe`) and non-PE `ApusDesk.exe`
        let slip_zip = tmp.path().join("slip.zip");
        {
            let f = std::fs::File::create(&slip_zip).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default();
            zw.start_file("../../ApusDesk.exe", opts).unwrap();
            zw.write_all(&fake_pe).unwrap();
            zw.finish().unwrap();
        }
        assert!(
            extract_windows_exe_from_package(&slip_zip, "slip.zip", &tmp.path().join("out1.exe"))
                .is_err()
        );

        let bad_pe_zip = tmp.path().join("bad-pe.zip");
        {
            let f = std::fs::File::create(&bad_pe_zip).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default();
            zw.start_file("ApusDesk.exe", opts).unwrap();
            zw.write_all(&vec![0x7Fu8; 6000]).unwrap();
            zw.finish().unwrap();
        }
        assert!(
            extract_windows_exe_from_package(
                &bad_pe_zip,
                "bad-pe.zip",
                &tmp.path().join("out2.exe")
            )
            .is_err()
        );
        assert!(
            !tmp.path().join("out2.exe").exists(),
            "failed Windows extraction must clean up partial output file"
        );

        // 6. Reject `MZ` stub without `PE\0\0` COFF signature at `e_lfanew`
        let missing_pe_sig_zip = tmp.path().join("missing-pe-sig.zip");
        {
            let mut mz_only = vec![0u8; 6000];
            mz_only[0..2].copy_from_slice(b"MZ");
            mz_only[60..64].copy_from_slice(&128u32.to_le_bytes());
            let f = std::fs::File::create(&missing_pe_sig_zip).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default();
            zw.start_file("ApusDesk.exe", opts).unwrap();
            zw.write_all(&mz_only).unwrap();
            zw.finish().unwrap();
        }
        assert!(
            extract_windows_exe_from_package(
                &missing_pe_sig_zip,
                "missing-pe-sig.zip",
                &tmp.path().join("out3.exe")
            )
            .is_err()
        );
        assert!(!tmp.path().join("out3.exe").exists());
    }

    #[cfg(feature = "installer")]
    #[test]
    fn multi_hop_symlink_escapes_are_blocked_and_framework_symlinks_work() {
        let tmp = tempfile::tempdir().unwrap();
        let mut fake_macho = vec![0x90u8; 6000];
        fake_macho[0..4].copy_from_slice(&[0xCF, 0xFA, 0xED, 0xFE]);
        let plist = b"<plist><dict><key>CFBundleVersion</key><string>0.8.1</string></dict></plist>";

        // Attack A: Two-hop directory symlink (`Contents/a -> ..`, `Contents/a/b/c/evil -> ../../../..`, file through `evil`)
        let two_hop_tar = tmp.path().join("two-hop-escape.app.tar.gz");
        {
            let f = std::fs::File::create(&two_hop_tar).unwrap();
            let enc = flate2::write::GzEncoder::new(f, flate2::Compression::fast());
            let mut builder = tar::Builder::new(enc);

            let mut s1 = tar::Header::new_gnu();
            s1.set_entry_type(tar::EntryType::Symlink);
            s1.set_size(0);
            s1.set_cksum();
            builder
                .append_link(&mut s1, "ApusDesk.app/Contents/a", "..")
                .unwrap();

            let mut s2 = tar::Header::new_gnu();
            s2.set_entry_type(tar::EntryType::Symlink);
            s2.set_size(0);
            s2.set_cksum();
            builder
                .append_link(&mut s2, "ApusDesk.app/Contents/a/b/c/evil", "../../../..")
                .unwrap();

            let payload = b"PWNED";
            let mut f_esc = tar::Header::new_gnu();
            f_esc.set_size(payload.len() as u64);
            f_esc.set_mode(0o644);
            f_esc.set_cksum();
            builder
                .append_data(
                    &mut f_esc,
                    "ApusDesk.app/Contents/a/b/c/evil/escaped.txt",
                    &payload[..],
                )
                .unwrap();

            let mut h1 = tar::Header::new_gnu();
            h1.set_size(plist.len() as u64);
            h1.set_mode(0o644);
            h1.set_cksum();
            builder
                .append_data(&mut h1, "ApusDesk.app/Contents/Info.plist", &plist[..])
                .unwrap();

            let mut h2 = tar::Header::new_gnu();
            h2.set_size(fake_macho.len() as u64);
            h2.set_mode(0o755);
            h2.set_cksum();
            builder
                .append_data(
                    &mut h2,
                    "ApusDesk.app/Contents/MacOS/ApusDesk",
                    &fake_macho[..],
                )
                .unwrap();

            builder.into_inner().unwrap().finish().unwrap();
        }
        let sandbox_a = tmp.path().join("sandbox_a").join("stage");
        assert!(
            extract_macos_app_tar_gz(&two_hop_tar, &sandbox_a).is_err(),
            "two-hop symlink escape must be rejected"
        );
        assert!(
            !tmp.path().join("sandbox_a").join("escaped.txt").exists(),
            "escaped.txt must NEVER be written outside dest_dir"
        );
        assert!(!tmp.path().join("escaped.txt").exists());

        // Attack B: Chained relative symlink (`Frameworks/Current -> ../..`, `Frameworks/MyLib -> Current/../../outside`)
        let chained_tar = tmp.path().join("chained-symlink-escape.app.tar.gz");
        {
            let f = std::fs::File::create(&chained_tar).unwrap();
            let enc = flate2::write::GzEncoder::new(f, flate2::Compression::fast());
            let mut builder = tar::Builder::new(enc);

            let mut s1 = tar::Header::new_gnu();
            s1.set_entry_type(tar::EntryType::Symlink);
            s1.set_size(0);
            s1.set_cksum();
            builder
                .append_link(&mut s1, "ApusDesk.app/Contents/Frameworks/Current", "../..")
                .unwrap();

            let mut s2 = tar::Header::new_gnu();
            s2.set_entry_type(tar::EntryType::Symlink);
            s2.set_size(0);
            s2.set_cksum();
            builder
                .append_link(
                    &mut s2,
                    "ApusDesk.app/Contents/Frameworks/MyLib",
                    "Current/../../outside",
                )
                .unwrap();

            let mut h1 = tar::Header::new_gnu();
            h1.set_size(plist.len() as u64);
            h1.set_mode(0o644);
            h1.set_cksum();
            builder
                .append_data(&mut h1, "ApusDesk.app/Contents/Info.plist", &plist[..])
                .unwrap();

            let mut h2 = tar::Header::new_gnu();
            h2.set_size(fake_macho.len() as u64);
            h2.set_mode(0o755);
            h2.set_cksum();
            builder
                .append_data(
                    &mut h2,
                    "ApusDesk.app/Contents/MacOS/ApusDesk",
                    &fake_macho[..],
                )
                .unwrap();

            builder.into_inner().unwrap().finish().unwrap();
        }
        assert!(
            extract_macos_app_tar_gz(&chained_tar, &tmp.path().join("sandbox_b")).is_err(),
            "chained relative symlink escape must be rejected"
        );

        // Legitimate macOS `.framework` internal symlinks (`Versions/Current -> A`, `Foo -> Versions/Current/Foo`)
        #[cfg(unix)]
        {
            let fw_tar = tmp.path().join("valid-framework.app.tar.gz");
            {
                let f = std::fs::File::create(&fw_tar).unwrap();
                let enc = flate2::write::GzEncoder::new(f, flate2::Compression::fast());
                let mut builder = tar::Builder::new(enc);

                let dylib = b"fake-dylib";
                let mut hd = tar::Header::new_gnu();
                hd.set_size(dylib.len() as u64);
                hd.set_mode(0o755);
                hd.set_cksum();
                builder
                    .append_data(
                        &mut hd,
                        "ApusDesk.app/Contents/Frameworks/Foo.framework/Versions/A/Foo",
                        &dylib[..],
                    )
                    .unwrap();

                let mut s1 = tar::Header::new_gnu();
                s1.set_entry_type(tar::EntryType::Symlink);
                s1.set_size(0);
                s1.set_cksum();
                builder
                    .append_link(
                        &mut s1,
                        "ApusDesk.app/Contents/Frameworks/Foo.framework/Versions/Current",
                        "A",
                    )
                    .unwrap();

                let mut s2 = tar::Header::new_gnu();
                s2.set_entry_type(tar::EntryType::Symlink);
                s2.set_size(0);
                s2.set_cksum();
                builder
                    .append_link(
                        &mut s2,
                        "ApusDesk.app/Contents/Frameworks/Foo.framework/Foo",
                        "Versions/Current/Foo",
                    )
                    .unwrap();

                let mut h1 = tar::Header::new_gnu();
                h1.set_size(plist.len() as u64);
                h1.set_mode(0o644);
                h1.set_cksum();
                builder
                    .append_data(&mut h1, "ApusDesk.app/Contents/Info.plist", &plist[..])
                    .unwrap();

                let mut h2 = tar::Header::new_gnu();
                h2.set_size(fake_macho.len() as u64);
                h2.set_mode(0o755);
                h2.set_cksum();
                builder
                    .append_data(
                        &mut h2,
                        "ApusDesk.app/Contents/MacOS/ApusDesk",
                        &fake_macho[..],
                    )
                    .unwrap();

                builder.into_inner().unwrap().finish().unwrap();
            }
            let extracted =
                extract_macos_app_tar_gz(&fw_tar, &tmp.path().join("sandbox_fw")).unwrap();
            assert_eq!(
                std::fs::read(
                    extracted
                        .join("Contents")
                        .join("Frameworks")
                        .join("Foo.framework")
                        .join("Foo")
                )
                .unwrap(),
                b"fake-dylib"
            );
        }
    }

    #[cfg(feature = "installer")]
    #[test]
    fn liveness_aware_cleanup_preserves_live_pids_and_cleans_macos_bundle_parent() {
        let tmp = tempfile::tempdir().unwrap();
        let apps_dir = tmp.path().join("Applications");
        let cur_exe = apps_dir
            .join("ApusDesk.app")
            .join("Contents")
            .join("MacOS")
            .join("ApusDesk");
        std::fs::create_dir_all(cur_exe.parent().unwrap()).unwrap();
        std::fs::write(&cur_exe, b"bin").unwrap();

        let my_pid = std::process::id();
        let dead_pid = 999_999_991u32;
        assert!(is_pid_alive(my_pid));
        assert!(!is_pid_alive(dead_pid));

        // Sibling backup & stage dirs in `/Applications` (parent of `ApusDesk.app`)
        let live_backup = apps_dir.join(format!(".apusdesk-backup-{my_pid}.app"));
        let dead_backup = apps_dir.join(format!(".apusdesk-backup-{dead_pid}.app"));
        let live_stage = apps_dir.join(format!(".apusdesk-stage-{my_pid}"));
        let dead_stage = apps_dir.join(format!(".apusdesk-stage-{dead_pid}"));
        for d in [&live_backup, &dead_backup, &live_stage, &dead_stage] {
            std::fs::create_dir_all(d).unwrap();
        }

        // `~/.apusdesk/updates` staging & elevated helper files
        let updates_dir = tmp.path().join("updates");
        let live_dl = updates_dir.join(format!("staging-{my_pid}-1700000000"));
        let dead_dl = updates_dir.join(format!("staging-{dead_pid}-1700000000"));
        std::fs::create_dir_all(&live_dl).unwrap();
        std::fs::create_dir_all(&dead_dl).unwrap();
        let live_spec = updates_dir.join(format!("elevated_apply_{my_pid}.json"));
        let dead_spec = updates_dir.join(format!("elevated_apply_{dead_pid}.json"));
        std::fs::write(&live_spec, b"{}").unwrap();
        std::fs::write(&dead_spec, b"{}").unwrap();

        cleanup_stale_update_files_for_paths(&cur_exe, &updates_dir);

        // Live PID artifacts MUST remain intact; dead PID artifacts MUST be removed!
        assert!(live_backup.exists());
        assert!(live_stage.exists());
        assert!(live_dl.exists());
        assert!(live_spec.exists());

        assert!(!dead_backup.exists());
        assert!(!dead_stage.exists());
        assert!(!dead_dl.exists());
        assert!(!dead_spec.exists());
    }

    #[cfg(all(feature = "installer", target_os = "macos"))]
    #[test]
    fn macos_codesign_roundtrip_execution_and_readonly_applications_permission_denied() {
        use std::os::unix::fs::PermissionsExt as _;
        use std::process::Command;

        let tmp = tempfile::tempdir().unwrap();
        let src_app = tmp.path().join("src").join("ApusDesk.app");
        let macos_dir = src_app.join("Contents").join("MacOS");
        let res_dir = src_app.join("Contents").join("Resources");
        std::fs::create_dir_all(&macos_dir).unwrap();
        std::fs::create_dir_all(&res_dir).unwrap();

        std::fs::copy("/usr/bin/true", macos_dir.join("ApusDesk")).unwrap();
        std::fs::set_permissions(
            macos_dir.join("ApusDesk"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        std::fs::write(res_dir.join("AppIcon.icns"), b"icon").unwrap();
        std::fs::write(
            src_app.join("Contents").join("Info.plist"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>dev.darling.apusdesk</string>
  <key>CFBundleName</key><string>ApusDesk</string>
  <key>CFBundleExecutable</key><string>ApusDesk</string>
  <key>CFBundleVersion</key><string>0.8.1</string>
</dict></plist>"#,
        )
        .unwrap();

        assert!(
            Command::new("codesign")
                .args(["--force", "--deep", "--sign", "-"])
                .arg(&src_app)
                .status()
                .unwrap()
                .success()
        );

        let tar_out = tmp.path().join("ApusDesk-0.8.1-macos-arm64.app.tar.gz");
        assert!(
            Command::new("tar")
                .env("COPYFILE_DISABLE", "1")
                .args(["-czf"])
                .arg(&tar_out)
                .arg("-C")
                .arg(tmp.path().join("src"))
                .arg("ApusDesk.app")
                .status()
                .unwrap()
                .success()
        );

        // Extract via `extract_macos_app_tar_gz`, verify Apple Silicon `codesign --verify --deep --strict`, and execute!
        let extracted_app =
            extract_macos_app_tar_gz(&tar_out, &tmp.path().join("extracted")).unwrap();
        assert!(
            Command::new("codesign")
                .args(["--verify", "--deep", "--strict"])
                .arg(&extracted_app)
                .status()
                .unwrap()
                .success(),
            "extracted ApusDesk.app must preserve valid macOS code signature seal"
        );
        assert!(
            Command::new(extracted_app.join("Contents").join("MacOS").join("ApusDesk"))
                .status()
                .unwrap()
                .success(),
            "extracted Mach-O binary must execute cleanly on Apple Silicon without SIGKILL"
        );

        // Non-writable `/Applications` simulation (`0555`) -> clean `PermissionDenied` error & zero leftover `.apusdesk-stage-*`
        if unsafe { libc::geteuid() } != 0 {
            let ro_apps = tmp.path().join("ReadOnlyApplications");
            let ro_bin = ro_apps
                .join("ApusDesk.app")
                .join("Contents")
                .join("MacOS")
                .join("ApusDesk");
            std::fs::create_dir_all(ro_bin.parent().unwrap()).unwrap();
            std::fs::write(&ro_bin, b"old").unwrap();
            std::fs::set_permissions(&ro_apps, std::fs::Permissions::from_mode(0o555)).unwrap();

            let err = match stage_and_swap_macos_target(&tar_out, &ro_bin) {
                Ok(_) => panic!("non-writable parent dir must fail cleanly"),
                Err(e) => format!("{e:#}"),
            };
            std::fs::set_permissions(&ro_apps, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert!(err.contains("没有写入权限"), "got: {err}");
            let leftovers: Vec<_> = std::fs::read_dir(&ro_apps)
                .unwrap()
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| n.starts_with(".apusdesk-"))
                .collect();
            assert!(leftovers.is_empty(), "leftover staging dirs: {leftovers:?}");
        }
    }

    #[cfg(feature = "client")]
    #[tokio::test]
    async fn rolled_back_primary_mirror_fails_over_to_fresh_secondary_source() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let keys = generate_pq_keypair().unwrap();
        let (pk1, sk) = parse_pq_signing_key(&keys.seed_hex).unwrap();
        let (pk2, _) = parse_pq_signing_key(&keys.seed_hex).unwrap();
        let platform = current_platform_key().unwrap_or("macos-arm64").to_string();
        let sha = sha256_hex(b"payload");

        let l_stale = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a_stale = l_stale.local_addr().unwrap();
        let l_fresh = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a_fresh = l_fresh.local_addr().unwrap();

        // Both v0.8.1 and v0.8.2 are genuinely signed by the trusted ML-DSA-65 key!
        let stale_manifest = UpdateManifest::sign_new(
            "0.8.1",
            "2026-12-15T00:00:00Z".into(),
            "stale mirror".into(),
            vec![UnsignedAssetInput {
                platform: platform.clone(),
                artifact: "ApusDesk-0.8.1.bin".into(),
                urls: vec![format!("http://{a_stale}/ApusDesk-0.8.1.bin")],
                sha256: sha.clone(),
                size: 7,
            }],
            pk1,
            &sk,
            true,
        )
        .unwrap();
        let stale_bytes = serde_json::to_vec(&stale_manifest).unwrap();

        let fresh_manifest = UpdateManifest::sign_new(
            "0.8.2",
            "2026-12-16T00:00:00Z".into(),
            "fresh Pages origin".into(),
            vec![UnsignedAssetInput {
                platform: platform.clone(),
                artifact: "ApusDesk-0.8.2.bin".into(),
                urls: vec![format!("http://{a_fresh}/ApusDesk-0.8.2.bin")],
                sha256: sha,
                size: 7,
            }],
            pk2,
            &sk,
            true,
        )
        .unwrap();
        let fresh_bytes = serde_json::to_vec(&fresh_manifest).unwrap();

        let t_stale = tokio::spawn(async move {
            if let Ok((mut s, _)) = l_stale.accept().await {
                let mut b = [0u8; 512];
                let _ = s.read(&mut b).await;
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    stale_bytes.len()
                );
                let _ = s.write_all(hdr.as_bytes()).await;
                let _ = s.write_all(&stale_bytes).await;
            }
        });
        let t_fresh = tokio::spawn(async move {
            if let Ok((mut s, _)) = l_fresh.accept().await {
                let mut b = [0u8; 512];
                let _ = s.read(&mut b).await;
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    fresh_bytes.len()
                );
                let _ = s.write_all(hdr.as_bytes()).await;
                let _ = s.write_all(&fresh_bytes).await;
            }
        });

        let temp_cfg = tempfile::tempdir().unwrap();
        // Client on 0.8.0 previously verified v0.8.2:
        save_update_state_in(
            temp_cfg.path(),
            &PersistedUpdateState {
                highest_seen_version: Some("0.8.2".into()),
                last_checked_unix_ms: 1,
            },
        )
        .unwrap();

        let client = HotUpdateClient::new(UpdateClientConfig {
            current_version: "0.8.0".into(),
            platform_key: platform,
            trusted_pubkey_b64: keys.public_key_b64,
            primary_base_url: format!("http://{a_fresh}"),
            custom_mirror_base_url: Some(format!("http://{a_stale}")),
            github_repo: None,
            config_dir: temp_cfg.path().to_path_buf(),
            connect_timeout: std::time::Duration::from_secs(2),
            read_timeout: std::time::Duration::from_secs(3),
            allow_loopback_http_for_test: true,
        })
        .unwrap();

        let (report, pending) = client
            .check_for_updates()
            .await
            .expect("must fail over past rolled-back v0.8.1 mirror to fresh v0.8.2 Pages source");
        assert!(report.update_available);
        assert_eq!(report.latest_version, "0.8.2");
        assert!(pending.is_some());

        t_stale.abort();
        t_fresh.abort();
    }

    #[cfg(feature = "client")]
    #[tokio::test]
    async fn redirect_ssrf_oversized_stream_and_truncated_stream_are_blocked() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let keys = generate_pq_keypair().unwrap();
        let (pk, sk) = parse_pq_signing_key(&keys.seed_hex).unwrap();
        let platform = current_platform_key().unwrap_or("macos-arm64").to_string();
        let real_payload = vec![0x42u8; 4096];
        let real_sha = sha256_hex(&real_payload);

        // Server 1: returns 302 redirect to AWS/Cloud metadata IP `http://169.254.169.254/latest/meta-data`
        let l_ssrf = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a_ssrf = l_ssrf.local_addr().unwrap();
        // Server 2: streams 8192 bytes when signed size is 4096 (no Content-Length -> unbounded stream attack)
        let l_over = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a_over = l_over.local_addr().unwrap();
        // Server 3: truncates stream at 1024 bytes when signed size is 4096
        let l_trunc = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a_trunc = l_trunc.local_addr().unwrap();

        let manifest = UpdateManifest::sign_new(
            "0.8.5",
            "2026-12-16T06:00:00Z".into(),
            "adversarial stream test".into(),
            vec![UnsignedAssetInput {
                platform: platform.clone(),
                artifact: "ApusDesk-0.8.5.bin".into(),
                urls: vec![
                    format!("http://{a_ssrf}/ApusDesk-0.8.5.bin"),
                    format!("http://{a_over}/ApusDesk-0.8.5.bin"),
                    format!("http://{a_trunc}/ApusDesk-0.8.5.bin"),
                ],
                sha256: real_sha,
                size: real_payload.len() as u64,
            }],
            pk,
            &sk,
            true,
        )
        .unwrap();

        let t1 = tokio::spawn(async move {
            if let Ok((mut s, _)) = l_ssrf.accept().await {
                let mut b = [0u8; 512];
                let _ = s.read(&mut b).await;
                let _ = s
                    .write_all(
                        b"HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
            }
        });
        let t2 = tokio::spawn(async move {
            if let Ok((mut s, _)) = l_over.accept().await {
                let mut b = [0u8; 512];
                let _ = s.read(&mut b).await;
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n").await;
                let _ = s.write_all(&vec![0x42u8; 8192]).await;
            }
        });
        let t3 = tokio::spawn(async move {
            if let Ok((mut s, _)) = l_trunc.accept().await {
                let mut b = [0u8; 512];
                let _ = s.read(&mut b).await;
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n").await;
                let _ = s.write_all(&vec![0x42u8; 1024]).await;
            }
        });

        let temp_cfg = tempfile::tempdir().unwrap();
        let cfg = UpdateClientConfig {
            current_version: "0.8.0".into(),
            platform_key: platform.clone(),
            trusted_pubkey_b64: keys.public_key_b64,
            primary_base_url: format!("http://{a_ssrf}"),
            custom_mirror_base_url: None,
            github_repo: None,
            config_dir: temp_cfg.path().to_path_buf(),
            connect_timeout: std::time::Duration::from_secs(2),
            read_timeout: std::time::Duration::from_secs(3),
            allow_loopback_http_for_test: true,
        };
        let client = HotUpdateClient::new(cfg).unwrap();
        let pending = VerifiedPendingUpdate {
            asset: manifest.platforms.get(&platform).unwrap().clone(),
            manifest,
            platform_key: platform,
            manifest_source_url: format!("http://{a_ssrf}/latest.json"),
            gateway: None,
        };

        let stage = temp_cfg.path().join("stage_adv");
        let err = client
            .download_verified_asset(&pending, &stage, |_| {})
            .await
            .expect_err("all 3 malicious servers (SSRF redirect, oversized stream, truncated stream) must be rejected");
        let msg = format!("{err:#}");
        assert!(msg.contains("拦截不安全的重定向目标") || msg.contains("169.254.169.254"), "got: {msg}");
        assert!(msg.contains("超出签名清单上限"), "got: {msg}");
        assert!(msg.contains("字节大小不匹配"), "got: {msg}");
        assert!(!stage.join("ApusDesk-0.8.5.bin").exists());
        assert!(!stage.join("ApusDesk-0.8.5.bin.part").exists());

        t1.abort();
        t2.abort();
        t3.abort();
    }

    #[cfg(feature = "installer")]
    #[test]
    fn pax_global_header_app_translocation_trailing_zip_slip_and_install_dir_perm_classification() {
        use std::io::Write as _;

        let tmp = tempfile::tempdir().unwrap();
        let mut fake_macho = vec![0x90u8; 6000];
        fake_macho[0..4].copy_from_slice(&[0xCF, 0xFA, 0xED, 0xFE]);
        let plist = b"<plist><dict><key>CFBundleVersion</key><string>0.8.1</string></dict></plist>";

        // 1. `.app.tar.gz` containing a PAX global header (`EntryType::XGlobalHeader`, path `pax_global_header`)
        //    MUST extract cleanly rather than failing top-level `ApusDesk.app` prefix check.
        let pax_tar_gz = tmp.path().join("pax.app.tar.gz");
        {
            let f = std::fs::File::create(&pax_tar_gz).unwrap();
            let enc = flate2::write::GzEncoder::new(f, flate2::Compression::fast());
            let mut builder = tar::Builder::new(enc);

            let pax_body = b"52 comment=79862a1d88a5d8e5f5a0c3b2a190817263544536\n";
            let mut gx = tar::Header::new_ustar();
            gx.set_entry_type(tar::EntryType::XGlobalHeader);
            gx.set_size(pax_body.len() as u64);
            gx.set_mode(0o644);
            gx.set_cksum();
            builder
                .append_data(&mut gx, "pax_global_header", &pax_body[..])
                .unwrap();

            let mut h1 = tar::Header::new_ustar();
            h1.set_size(plist.len() as u64);
            h1.set_mode(0o644);
            h1.set_cksum();
            builder
                .append_data(&mut h1, "ApusDesk.app/Contents/Info.plist", &plist[..])
                .unwrap();

            let mut h2 = tar::Header::new_ustar();
            h2.set_size(fake_macho.len() as u64);
            h2.set_mode(0o755);
            h2.set_cksum();
            builder
                .append_data(
                    &mut h2,
                    "ApusDesk.app/Contents/MacOS/ApusDesk",
                    &fake_macho[..],
                )
                .unwrap();

            builder.into_inner().unwrap().finish().unwrap();
        }
        let extracted_pax =
            extract_macos_app_tar_gz(&pax_tar_gz, &tmp.path().join("pax_out")).unwrap();
        assert_eq!(
            std::fs::read(extracted_pax.join("Contents/MacOS/ApusDesk")).unwrap(),
            fake_macho
        );

        // 2. Reject macOS Gatekeeper `/AppTranslocation/` read-only sandbox paths cleanly.
        let translocated = std::path::Path::new(
            "/private/var/folders/xx/yy/T/AppTranslocation/1234-ABCD/d/ApusDesk.app/Contents/MacOS/ApusDesk",
        );
        let tr_err = match stage_and_swap_macos_target(&pax_tar_gz, translocated) {
            Ok(_) => panic!("AppTranslocation path must be rejected"),
            Err(e) => format!("{e:#}"),
        };
        assert!(tr_err.contains("AppTranslocation"), "got: {tr_err}");

        // 3. Windows `.zip` with valid root `ApusDesk.exe` FIRST followed by a trailing Zip-Slip
        //    entry (`../../evil.dll`) MUST STILL be rejected!
        let mut fake_pe = vec![0u8; 6000];
        fake_pe[0..2].copy_from_slice(b"MZ");
        fake_pe[60..64].copy_from_slice(&128u32.to_le_bytes());
        fake_pe[128..132].copy_from_slice(b"PE\0\0");

        let trailing_slip_zip = tmp.path().join("trailing-slip.zip");
        {
            let f = std::fs::File::create(&trailing_slip_zip).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default();
            zw.start_file("ApusDesk.exe", opts).unwrap();
            zw.write_all(&fake_pe).unwrap();
            zw.start_file("../../evil.dll", opts).unwrap();
            zw.write_all(b"evil").unwrap();
            zw.finish().unwrap();
        }
        assert!(
            extract_windows_exe_from_package(
                &trailing_slip_zip,
                "trailing-slip.zip",
                &tmp.path().join("trailing_out.exe")
            )
            .is_err(),
            "trailing Zip-Slip entry after root ApusDesk.exe must be rejected"
        );

        // 4. Verify `is_install_dir_permission_denied` distinguishes read-only `exe_dir` (`true`)
        //    from unreadable `package_path` (`false`) so Windows UAC is never triggered spuriously.
        #[cfg(unix)]
        if unsafe { libc::geteuid() } != 0 {
            use std::os::unix::fs::PermissionsExt as _;

            let good_zip = tmp.path().join("good-win.zip");
            {
                let f = std::fs::File::create(&good_zip).unwrap();
                let mut zw = zip::ZipWriter::new(f);
                let opts = zip::write::SimpleFileOptions::default();
                zw.start_file("ApusDesk.exe", opts).unwrap();
                zw.write_all(&fake_pe).unwrap();
                zw.finish().unwrap();
            }

            let ro_install = tmp.path().join("ProgramFilesSim");
            std::fs::create_dir_all(&ro_install).unwrap();
            let ro_exe = ro_install.join("ApusDesk.exe");
            std::fs::write(&ro_exe, b"old-exe").unwrap();
            std::fs::set_permissions(&ro_install, std::fs::Permissions::from_mode(0o555)).unwrap();

            let err_ro_dir =
                atomic_swap_windows_exe_in_place(&good_zip, "good-win.zip", &ro_exe).unwrap_err();
            std::fs::set_permissions(&ro_install, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert!(
                is_install_dir_permission_denied(&err_ro_dir),
                "read-only install dir must classify as InstallDirPermissionDenied: {err_ro_dir:#}"
            );

            // Conversely, unreadable `package_path` inside a writable install dir MUST NOT classify as InstallDirPermissionDenied!
            let unreadable_zip = tmp.path().join("locked.zip");
            std::fs::copy(&good_zip, &unreadable_zip).unwrap();
            std::fs::set_permissions(&unreadable_zip, std::fs::Permissions::from_mode(0o000))
                .unwrap();
            let err_locked_pkg =
                atomic_swap_windows_exe_in_place(&unreadable_zip, "locked.zip", &ro_exe)
                    .unwrap_err();
            std::fs::set_permissions(&unreadable_zip, std::fs::Permissions::from_mode(0o644))
                .unwrap();
            assert!(
                !is_install_dir_permission_denied(&err_locked_pkg),
                "unreadable package_path must NOT trigger UAC elevation: {err_locked_pkg:#}"
            );
            assert_eq!(std::fs::read(&ro_exe).unwrap(), b"old-exe");
        }
    }

    #[cfg(feature = "client")]
    #[tokio::test]
    async fn dev_version_does_not_poison_rollback_state_and_stale_mirror_or_stalled_handshake_fails_over()
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let keys = generate_pq_keypair().unwrap();
        let (pk_v1, sk) = parse_pq_signing_key(&keys.seed_hex).unwrap();
        let (pk_v3, _) = parse_pq_signing_key(&keys.seed_hex).unwrap();
        let platform = current_platform_key().unwrap_or("macos-arm64").to_string();
        let sha = sha256_hex(b"payload");

        // Server 1: accepts TCP connection and stalls forever without sending HTTP headers (simulating TLS/SNI blackhole)
        let l_stall = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a_stall = l_stall.local_addr().unwrap();
        // Server 2: serves older signed v0.8.1 manifest (`CurrentIsNewer` when client is on v0.8.2)
        let l_old = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a_old = l_old.local_addr().unwrap();
        // Server 3: serves fresh signed v0.8.3 manifest
        let l_new = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a_new = l_new.local_addr().unwrap();

        let m_v081 = UpdateManifest::sign_new(
            "0.8.1",
            "2026-12-15T00:00:00Z".into(),
            "old mirror".into(),
            vec![UnsignedAssetInput {
                platform: platform.clone(),
                artifact: "ApusDesk-0.8.1.bin".into(),
                urls: vec![format!("http://{a_old}/ApusDesk-0.8.1.bin")],
                sha256: sha.clone(),
                size: 7,
            }],
            pk_v1,
            &sk,
            true,
        )
        .unwrap();
        let m_v081_bytes = serde_json::to_vec(&m_v081).unwrap();

        let m_v083 = UpdateManifest::sign_new(
            "0.8.3",
            "2026-12-16T00:00:00Z".into(),
            "fresh Pages".into(),
            vec![UnsignedAssetInput {
                platform: platform.clone(),
                artifact: "ApusDesk-0.8.3.bin".into(),
                urls: vec![format!("http://{a_new}/ApusDesk-0.8.3.bin")],
                sha256: sha,
                size: 7,
            }],
            pk_v3,
            &sk,
            true,
        )
        .unwrap();
        let m_v083_bytes = serde_json::to_vec(&m_v083).unwrap();

        let t_stall = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((sock, _)) = l_stall.accept().await {
                held.push(sock);
            }
        });
        let t_old = tokio::spawn(async move {
            for _ in 0..4 {
                let Ok((mut s, _)) = l_old.accept().await else {
                    break;
                };
                let mut b = [0u8; 512];
                let _ = s.read(&mut b).await;
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    m_v081_bytes.len()
                );
                let _ = s.write_all(hdr.as_bytes()).await;
                let _ = s.write_all(&m_v081_bytes).await;
            }
        });
        let t_new = tokio::spawn(async move {
            for _ in 0..4 {
                let Ok((mut s, _)) = l_new.accept().await else {
                    break;
                };
                let mut b = [0u8; 512];
                let _ = s.read(&mut b).await;
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    m_v083_bytes.len()
                );
                let _ = s.write_all(hdr.as_bytes()).await;
                let _ = s.write_all(&m_v083_bytes).await;
            }
        });

        let temp_cfg = tempfile::tempdir().unwrap();

        // A. Unreleased local dev build `0.9.0` checks against `v0.8.1` server -> reports `CurrentIsNewer`
        //    AND MUST NOT poison `highest_seen_version` with `"0.9.0"`!
        let dev_client = HotUpdateClient::new(UpdateClientConfig {
            current_version: "0.9.0".into(),
            platform_key: platform.clone(),
            trusted_pubkey_b64: keys.public_key_b64.clone(),
            primary_base_url: format!("http://{a_old}"),
            custom_mirror_base_url: None,
            github_repo: None,
            config_dir: temp_cfg.path().to_path_buf(),
            connect_timeout: std::time::Duration::from_millis(400),
            read_timeout: std::time::Duration::from_millis(600),
            allow_loopback_http_for_test: true,
        })
        .unwrap();
        let (dev_rep, dev_pending) = dev_client.check_for_updates().await.unwrap();
        assert!(!dev_rep.update_available);
        assert!(dev_pending.is_none());
        assert_eq!(
            load_update_state_in(temp_cfg.path())
                .highest_seen_version
                .as_deref(),
            Some("0.8.1"),
            "local unreleased 0.9.0 build must NOT write 0.9.0 into highest_seen_version"
        );

        // B. Official `0.8.2` client with freshly empty state (`highest_seen == None`) where custom
        //    mirror #1 (`a_old`) serves lagging `0.8.1` (`CurrentIsNewer`) while primary Pages (`a_new`)
        //    has `0.8.3`: must NOT stop at `0.8.1`, must discover `0.8.3`!
        let fresh_cfg_dir = tempfile::tempdir().unwrap();
        let lagging_mirror_client = HotUpdateClient::new(UpdateClientConfig {
            current_version: "0.8.2".into(),
            platform_key: platform.clone(),
            trusted_pubkey_b64: keys.public_key_b64.clone(),
            primary_base_url: format!("http://{a_new}"),
            custom_mirror_base_url: Some(format!("http://{a_old}")),
            github_repo: None,
            config_dir: fresh_cfg_dir.path().to_path_buf(),
            connect_timeout: std::time::Duration::from_millis(400),
            read_timeout: std::time::Duration::from_millis(600),
            allow_loopback_http_for_test: true,
        })
        .unwrap();
        let (rep_b, pending_b) = lagging_mirror_client.check_for_updates().await.unwrap();
        assert!(rep_b.update_available);
        assert_eq!(rep_b.latest_version, "0.8.3");
        assert!(pending_b.is_some());

        // C. Blackholed/stalled custom mirror (`a_stall`) times out quickly and fails over to `a_new` (`0.8.3`).
        let stall_client = HotUpdateClient::new(UpdateClientConfig {
            current_version: "0.8.0".into(),
            platform_key: platform,
            trusted_pubkey_b64: keys.public_key_b64,
            primary_base_url: format!("http://{a_new}"),
            custom_mirror_base_url: Some(format!("http://{a_stall}")),
            github_repo: None,
            config_dir: temp_cfg.path().to_path_buf(),
            connect_timeout: std::time::Duration::from_millis(400),
            read_timeout: std::time::Duration::from_millis(600),
            allow_loopback_http_for_test: true,
        })
        .unwrap();
        let (rep_c, pending_c) = stall_client.check_for_updates().await.unwrap();
        assert!(rep_c.update_available);
        assert_eq!(rep_c.latest_version, "0.8.3");
        assert!(pending_c.is_some());

        t_stall.abort();
        t_old.abort();
        t_new.abort();
    }

    #[cfg(feature = "client")]
    #[tokio::test]
    async fn cloudflare_pages_identity_encoding_missing_content_length_and_overwritten_asset_404_failover() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        assert_eq!(CLOUDFLARE_PAGES_MAX_ASSET_BYTES, 25 * 1024 * 1024);
        assert_eq!(DEFAULT_UPDATE_BASE_URL, "https://dl.alienware.eu.org");

        let keys = generate_pq_keypair().unwrap();
        let (pk, sk) = parse_pq_signing_key(&keys.seed_hex).unwrap();
        let platform = current_platform_key().unwrap_or("macos-arm64").to_string();

        let archive_bytes = b"cf-pages-pq-signed-archive-payload-bytes-v0.8.5".to_vec();
        let archive_sha = sha256_hex(&archive_bytes);

        let l_pages = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a_pages = l_pages.local_addr().unwrap();
        let l_gh = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a_gh = l_gh.local_addr().unwrap();

        let manifest = UpdateManifest::sign_new(
            "0.8.5",
            "2026-12-16T08:00:00Z".into(),
            "Cloudflare Pages cardless static mirror + GitHub fallback".into(),
            vec![UnsignedAssetInput {
                platform: platform.clone(),
                artifact: "ApusDesk-0.8.5-macos-arm64.app.tar.gz".into(),
                urls: vec![
                    format!("http://{a_pages}/releases/v0.8.5/ApusDesk-0.8.5-macos-arm64.app.tar.gz"),
                    format!("http://{a_gh}/releases/download/v0.8.5/ApusDesk-0.8.5-macos-arm64.app.tar.gz"),
                ],
                sha256: archive_sha,
                size: archive_bytes.len() as u64,
            }],
            pk,
            &sk,
            true,
        )
        .unwrap();
        let manifest_json = serde_json::to_vec(&manifest).unwrap();

        // Cloudflare Pages mock:
        // 1st request: GET /latest.json -> asserts `accept-encoding: identity` and omits Content-Length
        // 2nd request: GET /releases/v0.8.5/... -> simulates overwritten old deployment returning 404.html (404 Not Found)
        let t_pages = tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut s, _)) = l_pages.accept().await else {
                    break;
                };
                let mut req_buf = [0u8; 2048];
                let n = s.read(&mut req_buf).await.unwrap_or(0);
                let req_str = String::from_utf8_lossy(&req_buf[..n]).to_ascii_lowercase();
                assert!(
                    req_str.contains("accept-encoding: identity"),
                    "HotUpdateClient must send Accept-Encoding: identity to avoid Cloudflare Pages transparent compression; got:\n{req_str}"
                );
                if req_str.contains("get /latest.json") {
                    // Omit Content-Length to simulate HTTP/2 / edge streaming without upfront Content-Length
                    let _ = s
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n")
                        .await;
                    let _ = s.write_all(&manifest_json).await;
                } else {
                    let _ = s
                        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<h1>404 Not Found</h1>")
                        .await;
                }
            }
        });

        // GitHub Release fallback mock: asserts `accept-encoding: identity`, serves raw bytes without Content-Length
        let expected_archive = archive_bytes.clone();
        let t_gh = tokio::spawn(async move {
            if let Ok((mut s, _)) = l_gh.accept().await {
                let mut req_buf = [0u8; 2048];
                let n = s.read(&mut req_buf).await.unwrap_or(0);
                let req_str = String::from_utf8_lossy(&req_buf[..n]).to_ascii_lowercase();
                assert!(
                    req_str.contains("accept-encoding: identity"),
                    "asset download must send Accept-Encoding: identity; got:\n{req_str}"
                );
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n")
                    .await;
                let _ = s.write_all(&expected_archive).await;
            }
        });

        let temp_cfg = tempfile::tempdir().unwrap();
        let client = HotUpdateClient::new(UpdateClientConfig {
            current_version: "0.8.0".into(),
            platform_key: platform,
            trusted_pubkey_b64: keys.public_key_b64,
            primary_base_url: format!("http://{a_pages}"),
            custom_mirror_base_url: None,
            github_repo: None,
            config_dir: temp_cfg.path().to_path_buf(),
            connect_timeout: std::time::Duration::from_secs(2),
            read_timeout: std::time::Duration::from_secs(3),
            allow_loopback_http_for_test: true,
        })
        .unwrap();

        let (report, pending) = client.check_for_updates().await.unwrap();
        assert!(report.update_available);
        assert_eq!(report.latest_version, "0.8.5");
        let pending = pending.expect("verified pending update");

        let stage = temp_cfg.path().join("cf_pages_stage");
        let (dl_path, winning_host) = client
            .download_verified_asset(&pending, &stage, |_| {})
            .await
            .expect("must fail over cleanly from 404 Pages asset to GitHub fallback");
        assert_eq!(winning_host, a_gh.to_string());
        assert_eq!(std::fs::read(&dl_path).unwrap(), archive_bytes);

        t_pages.abort();
        t_gh.abort();
    }

    #[cfg(feature = "client")]
    #[tokio::test]
    async fn forced_gzip_manifest_tar_gz_content_encoding_and_lagging_up_to_date_custom_mirror() {
        use std::io::Write as _;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let keys = generate_pq_keypair().unwrap();
        let (pk1, sk) = parse_pq_signing_key(&keys.seed_hex).unwrap();
        let (pk2, _) = parse_pq_signing_key(&keys.seed_hex).unwrap();
        let platform = current_platform_key().unwrap_or("macos-arm64").to_string();

        // Build a real gzip-compressed `.app.tar.gz` byte payload so it starts with `[0x1f, 0x8b]`
        let mut tar_gz_bytes = Vec::new();
        {
            let mut enc = flate2::write::GzEncoder::new(&mut tar_gz_bytes, flate2::Compression::fast());
            enc.write_all(b"real-gzip-archive-bytes-for-content-encoding-header-probe")
                .unwrap();
            enc.finish().unwrap();
        }
        let archive_sha = sha256_hex(&tar_gz_bytes);

        // Server 1 (custom mirror #1): serves a gzip bomb on `/latest.json` (compressed < 2 KiB, expands > MAX_MANIFEST_BYTES)
        let l_bomb = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a_bomb = l_bomb.local_addr().unwrap();
        // Server 2 (custom mirror #2): lagging at v0.8.0 (`UpToDate` relative to client v0.8.0)
        let l_lag = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a_lag = l_lag.local_addr().unwrap();
        // Server 3 (primary Cloudflare Pages): serves v0.8.1 `/latest.json` with forced `Content-Encoding: gzip`
        // AND serves `.app.tar.gz` with `Content-Encoding: gzip` on the raw `.tar.gz` bytes!
        let l_pages = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a_pages = l_pages.local_addr().unwrap();

        let m_v080 = UpdateManifest::sign_new(
            "0.8.0",
            "2026-12-15T00:00:00Z".into(),
            "lagging custom mirror on v0.8.0".into(),
            vec![UnsignedAssetInput {
                platform: platform.clone(),
                artifact: "ApusDesk-0.8.0-macos-arm64.app.tar.gz".into(),
                urls: vec![format!("http://{a_lag}/releases/v0.8.0/ApusDesk-0.8.0-macos-arm64.app.tar.gz")],
                sha256: archive_sha.clone(),
                size: tar_gz_bytes.len() as u64,
            }],
            pk1,
            &sk,
            true,
        )
        .unwrap();
        let m_v080_json = serde_json::to_vec(&m_v080).unwrap();

        let m_v081 = UpdateManifest::sign_new(
            "0.8.1",
            "2026-12-16T08:00:00Z".into(),
            "fresh Pages v0.8.1".into(),
            vec![UnsignedAssetInput {
                platform: platform.clone(),
                artifact: "ApusDesk-0.8.1-macos-arm64.app.tar.gz".into(),
                urls: vec![format!(
                    "http://{a_pages}/releases/v0.8.1/ApusDesk-0.8.1-macos-arm64.app.tar.gz"
                )],
                sha256: archive_sha,
                size: tar_gz_bytes.len() as u64,
            }],
            pk2,
            &sk,
            true,
        )
        .unwrap();
        let m_v081_json = serde_json::to_vec(&m_v081).unwrap();
        let mut m_v081_gzipped = Vec::new();
        {
            let mut enc =
                flate2::write::GzEncoder::new(&mut m_v081_gzipped, flate2::Compression::fast());
            enc.write_all(&m_v081_json).unwrap();
            enc.finish().unwrap();
        }

        let mut bomb_gzipped = Vec::new();
        {
            let mut enc =
                flate2::write::GzEncoder::new(&mut bomb_gzipped, flate2::Compression::best());
            enc.write_all(&vec![b' '; MAX_MANIFEST_BYTES + 64 * 1024])
                .unwrap();
            enc.finish().unwrap();
        }
        assert!(bomb_gzipped.len() < 4096);

        let t_bomb = tokio::spawn(async move {
            if let Ok((mut s, _)) = l_bomb.accept().await {
                let mut b = [0u8; 1024];
                let _ = s.read(&mut b).await;
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    bomb_gzipped.len()
                );
                let _ = s.write_all(hdr.as_bytes()).await;
                let _ = s.write_all(&bomb_gzipped).await;
            }
        });

        let t_lag = tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut s, _)) = l_lag.accept().await else {
                    break;
                };
                let mut b = [0u8; 1024];
                let n = s.read(&mut b).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&b[..n]);
                if req.contains("GET /latest.json") {
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        m_v080_json.len()
                    );
                    let _ = s.write_all(hdr.as_bytes()).await;
                    let _ = s.write_all(&m_v080_json).await;
                } else {
                    let _ = s
                        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                }
            }
        });

        let tar_gz_for_srv = tar_gz_bytes.clone();
        let t_pages = tokio::spawn(async move {
            for _ in 0..3 {
                let Ok((mut s, _)) = l_pages.accept().await else {
                    break;
                };
                let mut b = [0u8; 1024];
                let n = s.read(&mut b).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&b[..n]);
                if req.contains("GET /latest.json") {
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        m_v081_gzipped.len()
                    );
                    let _ = s.write_all(hdr.as_bytes()).await;
                    let _ = s.write_all(&m_v081_gzipped).await;
                } else {
                    // Simulate edge erroneously attaching `Content-Encoding: gzip` to raw `.app.tar.gz` bytes:
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/gzip\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        tar_gz_for_srv.len()
                    );
                    let _ = s.write_all(hdr.as_bytes()).await;
                    let _ = s.write_all(&tar_gz_for_srv).await;
                }
            }
        });

        let temp_cfg = tempfile::tempdir().unwrap();

        // 1. Gzip-bomb `/latest.json` MUST be strictly rejected!
        let bomb_client = HotUpdateClient::new(UpdateClientConfig {
            current_version: "0.8.0".into(),
            platform_key: platform.clone(),
            trusted_pubkey_b64: keys.public_key_b64.clone(),
            primary_base_url: format!("http://{a_bomb}"),
            custom_mirror_base_url: None,
            github_repo: None,
            config_dir: temp_cfg.path().to_path_buf(),
            connect_timeout: std::time::Duration::from_secs(2),
            read_timeout: std::time::Duration::from_secs(3),
            allow_loopback_http_for_test: true,
        })
        .unwrap();
        let bomb_err = format!("{:#}", bomb_client.check_for_updates().await.unwrap_err());
        assert!(
            bomb_err.contains("gzip 解压后超出最大体积限制"),
            "expected gzip bomb rejection, got: {bomb_err}"
        );

        // 2. Lagging custom mirror (`a_lag` serving v0.8.0 `UpToDate`) MUST NOT hide v0.8.1 on `a_pages`,
        //    forced `Content-Encoding: gzip` on `/latest.json` MUST gunzip & verify ML-DSA-65 cleanly,
        //    and `Content-Encoding: gzip` on raw `.app.tar.gz` MUST preserve exact `.tar.gz` bytes!
        let client = HotUpdateClient::new(UpdateClientConfig {
            current_version: "0.8.0".into(),
            platform_key: platform,
            trusted_pubkey_b64: keys.public_key_b64,
            primary_base_url: format!("http://{a_pages}"),
            custom_mirror_base_url: Some(format!("http://{a_lag}")),
            github_repo: None,
            config_dir: temp_cfg.path().to_path_buf(),
            connect_timeout: std::time::Duration::from_secs(2),
            read_timeout: std::time::Duration::from_secs(3),
            allow_loopback_http_for_test: true,
        })
        .unwrap();
        let (rep, pending) = client.check_for_updates().await.unwrap();
        assert!(rep.update_available);
        assert_eq!(rep.latest_version, "0.8.1");

        let stage = temp_cfg.path().join("tar_gz_ce_stage");
        let (dl_path, winning_host) = client
            .download_verified_asset(&pending.unwrap(), &stage, |_| {})
            .await
            .unwrap();
        assert_eq!(winning_host, a_pages.to_string());
        assert_eq!(std::fs::read(&dl_path).unwrap(), tar_gz_bytes);

        t_bomb.abort();
        t_lag.abort();
        t_pages.abort();
    }

    #[cfg(feature = "client")]
    #[tokio::test]
    async fn friendly_no_update_messages_and_strict_security_alert_separation() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let trusted_keys = generate_pq_keypair().unwrap();
        let (trusted_pk, trusted_sk) = parse_pq_signing_key(&trusted_keys.seed_hex).unwrap();
        let attacker_keys = generate_pq_keypair().unwrap();
        let (attacker_pk, attacker_sk) = parse_pq_signing_key(&attacker_keys.seed_hex).unwrap();
        let platform = current_platform_key().unwrap_or("macos-arm64").to_string();

        // Helper to spawn a persistent mock HTTP server returning a fixed response.
        async fn spawn_fixed_http_server(raw_response: Vec<u8>) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let handle = tokio::spawn(async move {
                while let Ok((mut s, _)) = listener.accept().await {
                    let mut buf = [0u8; 1024];
                    let _ = s.read(&mut buf).await;
                    let _ = s.write_all(&raw_response).await;
                }
            });
            (addr, handle)
        }

        let (a_522, t_522) = spawn_fixed_http_server(
            b"HTTP/1.1 522 Connection Timed Out\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_vec(),
        )
        .await;
        let (a_404, t_404) = spawn_fixed_http_server(
            b"HTTP/1.1 404 Not Found\r\nContent-Type: text/html\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found"
                .to_vec(),
        )
        .await;
        let (a_html, t_html) = spawn_fixed_http_server(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 29\r\nConnection: close\r\n\r\n<!doctype html><html></html>\n"
                .to_vec(),
        )
        .await;
        let (a_ssrf, t_ssrf) = spawn_fixed_http_server(
            b"HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_vec(),
        )
        .await;

        let forged_manifest = UpdateManifest::sign_new(
            "0.8.9",
            "2026-12-16T08:00:00Z".into(),
            "forged key".into(),
            vec![UnsignedAssetInput {
                platform: platform.clone(),
                artifact: "ApusDesk-0.8.9.bin".into(),
                urls: vec![format!("http://{a_404}/ApusDesk-0.8.9.bin")],
                sha256: sha256_hex(b"abc"),
                size: 3,
            }],
            attacker_pk,
            &attacker_sk,
            true,
        )
        .unwrap();
        let forged_json = serde_json::to_vec(&forged_manifest).unwrap();
        let mut forged_resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            forged_json.len()
        )
        .into_bytes();
        forged_resp.extend_from_slice(&forged_json);
        let (a_forged, t_forged) = spawn_fixed_http_server(forged_resp).await;

        let old_signed = UpdateManifest::sign_new(
            "0.8.1",
            "2026-12-16T08:00:00Z".into(),
            "old genuine release".into(),
            vec![UnsignedAssetInput {
                platform: platform.clone(),
                artifact: "ApusDesk-0.8.1.bin".into(),
                urls: vec![format!("http://{a_404}/ApusDesk-0.8.1.bin")],
                sha256: sha256_hex(b"abc"),
                size: 3,
            }],
            trusted_pk,
            &trusted_sk,
            true,
        )
        .unwrap();
        let old_json = serde_json::to_vec(&old_signed).unwrap();
        let mut old_resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            old_json.len()
        )
        .into_bytes();
        old_resp.extend_from_slice(&old_json);
        let (a_old_signed, t_old_signed) = spawn_fixed_http_server(old_resp).await;

        // Grab a guaranteed-closed loopback port for pure transport failure testing.
        let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a_closed = closed_listener.local_addr().unwrap();
        drop(closed_listener);

        let temp_cfg = tempfile::tempdir().unwrap();

        // 1. Upstream HTTP 522 + official HTTP 404 (undeployed release manifest):
        //    Must yield friendly `NoPublishedManifest` ("暂无可用更新，当前已是最新版本 v0.8.1"),
        //    never dump raw HTTP 522/404 in user_message, and never touch highest_seen_version.
        let c_no_rel = HotUpdateClient::new(UpdateClientConfig {
            current_version: "v0.8.1".into(),
            platform_key: platform.clone(),
            trusted_pubkey_b64: trusted_keys.public_key_b64.clone(),
            primary_base_url: format!("http://{a_404}"),
            custom_mirror_base_url: Some(format!("http://{a_522}")),
            github_repo: None,
            config_dir: temp_cfg.path().to_path_buf(),
            connect_timeout: std::time::Duration::from_secs(1),
            read_timeout: std::time::Duration::from_secs(2),
            allow_loopback_http_for_test: true,
        })
        .unwrap();
        let err_no_rel = c_no_rel.check_for_updates().await.unwrap_err();
        let uc_no_rel = err_no_rel.downcast_ref::<UpdateCheckError>().unwrap();
        assert_eq!(uc_no_rel.kind, UpdateCheckErrorKind::NoPublishedManifest);
        assert!(!uc_no_rel.is_security_alert());
        assert_eq!(uc_no_rel.user_message, "暂无可用更新，当前已是最新版本 v0.8.1");
        assert!(!uc_no_rel.user_message.contains("HTTP"));
        assert_eq!(uc_no_rel.technical_details.len(), 2);
        assert!(uc_no_rel.technical_details[0].contains("HTTP 522"));
        assert!(uc_no_rel.technical_details[1].contains("HTTP 404"));
        assert_eq!(
            load_update_state_in(temp_cfg.path()).highest_seen_version,
            None,
            "404 must not write update_state.json"
        );

        // 2. Only custom mirror returned 404 while official primary returned 522:
        //    Must NOT claim official channel confirmed latest; classifies as `ServiceUnavailable`.
        let c_custom_404 = HotUpdateClient::new(UpdateClientConfig {
            current_version: "0.8.1".into(),
            platform_key: platform.clone(),
            trusted_pubkey_b64: trusted_keys.public_key_b64.clone(),
            primary_base_url: format!("http://{a_522}"),
            custom_mirror_base_url: Some(format!("http://{a_404}")),
            github_repo: None,
            config_dir: temp_cfg.path().to_path_buf(),
            connect_timeout: std::time::Duration::from_secs(1),
            read_timeout: std::time::Duration::from_secs(2),
            allow_loopback_http_for_test: true,
        })
        .unwrap();
        let err_c404 = c_custom_404.check_for_updates().await.unwrap_err();
        let uc_c404 = err_c404.downcast_ref::<UpdateCheckError>().unwrap();
        assert_eq!(uc_c404.kind, UpdateCheckErrorKind::ServiceUnavailable);
        assert!(!uc_c404.is_security_alert());
        assert!(uc_c404.user_message.contains("优选镜像源"));

        // 3. HTTP 522 + offline connection failure (e.g. Pages syncing while GitHub unreachable):
        //    Must classify as friendly `ServiceUnavailable` without raw HTTP codes.
        let c_522_offline = HotUpdateClient::new(UpdateClientConfig {
            current_version: "0.8.1".into(),
            platform_key: platform.clone(),
            trusted_pubkey_b64: trusted_keys.public_key_b64.clone(),
            primary_base_url: format!("http://{a_closed}"),
            custom_mirror_base_url: Some(format!("http://{a_522}")),
            github_repo: None,
            config_dir: temp_cfg.path().to_path_buf(),
            connect_timeout: std::time::Duration::from_secs(1),
            read_timeout: std::time::Duration::from_secs(2),
            allow_loopback_http_for_test: true,
        })
        .unwrap();
        let err_522 = c_522_offline.check_for_updates().await.unwrap_err();
        let uc_522 = err_522.downcast_ref::<UpdateCheckError>().unwrap();
        assert_eq!(uc_522.kind, UpdateCheckErrorKind::ServiceUnavailable);
        assert!(!uc_522.is_security_alert());
        assert_eq!(
            uc_522.user_message,
            "暂无可用更新（更新源正在同步或暂不可用，请稍后再试）"
        );

        // 4. Pure network offline (all sources connection-refused):
        let c_offline = HotUpdateClient::new(UpdateClientConfig {
            current_version: "0.8.1".into(),
            platform_key: platform.clone(),
            trusted_pubkey_b64: trusted_keys.public_key_b64.clone(),
            primary_base_url: format!("http://{a_closed}"),
            custom_mirror_base_url: None,
            github_repo: None,
            config_dir: temp_cfg.path().to_path_buf(),
            connect_timeout: std::time::Duration::from_secs(1),
            read_timeout: std::time::Duration::from_secs(2),
            allow_loopback_http_for_test: true,
        })
        .unwrap();
        let err_off = c_offline.check_for_updates().await.unwrap_err();
        let uc_off = err_off.downcast_ref::<UpdateCheckError>().unwrap();
        assert_eq!(uc_off.kind, UpdateCheckErrorKind::NetworkUnreachable);
        assert!(!uc_off.is_security_alert());
        assert_eq!(uc_off.user_message, "暂时无法连接更新服务器，请检查网络后重试");

        // 5. 200 OK HTML webpage instead of JSON manifest:
        let c_html = HotUpdateClient::new(UpdateClientConfig {
            current_version: "0.8.1".into(),
            platform_key: platform.clone(),
            trusted_pubkey_b64: trusted_keys.public_key_b64.clone(),
            primary_base_url: format!("http://{a_html}"),
            custom_mirror_base_url: None,
            github_repo: None,
            config_dir: temp_cfg.path().to_path_buf(),
            connect_timeout: std::time::Duration::from_secs(1),
            read_timeout: std::time::Duration::from_secs(2),
            allow_loopback_http_for_test: true,
        })
        .unwrap();
        let err_html = c_html.check_for_updates().await.unwrap_err();
        let uc_html = err_html.downcast_ref::<UpdateCheckError>().unwrap();
        assert_eq!(uc_html.kind, UpdateCheckErrorKind::InvalidManifestResponse);
        assert!(!uc_html.is_security_alert());
        assert!(uc_html.user_message.contains("网页内容"));
        assert!(!uc_html.user_message.contains("column"));

        // 6. Anti-rollback consistency when `highest_seen > current` and server returns 404:
        //    Must NOT falsely claim v0.8.0 is the latest version when v0.8.2 was previously verified!
        save_update_state_in(
            temp_cfg.path(),
            &PersistedUpdateState {
                highest_seen_version: Some("0.8.2".into()),
                last_checked_unix_ms: 123,
            },
        )
        .unwrap();
        let c_prior_higher = HotUpdateClient::new(UpdateClientConfig {
            current_version: "0.8.0".into(),
            platform_key: platform.clone(),
            trusted_pubkey_b64: trusted_keys.public_key_b64.clone(),
            primary_base_url: format!("http://{a_404}"),
            custom_mirror_base_url: None,
            github_repo: None,
            config_dir: temp_cfg.path().to_path_buf(),
            connect_timeout: std::time::Duration::from_secs(1),
            read_timeout: std::time::Duration::from_secs(2),
            allow_loopback_http_for_test: true,
        })
        .unwrap();
        let err_prior = c_prior_higher.check_for_updates().await.unwrap_err();
        let uc_prior = err_prior.downcast_ref::<UpdateCheckError>().unwrap();
        assert_eq!(uc_prior.kind, UpdateCheckErrorKind::ServiceUnavailable);
        assert!(uc_prior.user_message.contains("v0.8.2"));
        assert!(!uc_prior.user_message.contains("当前已是最新版本"));

        // 7. CRITICAL SECURITY INVARIANTS: Forged signature, rollback attack, or SSRF redirect on
        //    Source 1 MUST NEVER be masked as "暂无可用更新" by an HTTP 404 on fallback Source 2!
        for (evil_addr, expected_keyword) in [
            (a_forged, "签名校验未通过"),
            (a_old_signed, "版本回滚"),
            (a_ssrf, "拦截不安全的重定向目标"),
        ] {
            let c_sec = HotUpdateClient::new(UpdateClientConfig {
                current_version: "0.8.0".into(),
                platform_key: platform.clone(),
                trusted_pubkey_b64: trusted_keys.public_key_b64.clone(),
                primary_base_url: format!("http://{a_404}"),
                custom_mirror_base_url: Some(format!("http://{evil_addr}")),
                github_repo: None,
                config_dir: temp_cfg.path().to_path_buf(),
                connect_timeout: std::time::Duration::from_secs(1),
                read_timeout: std::time::Duration::from_secs(2),
                allow_loopback_http_for_test: true,
            })
            .unwrap();
            let err_sec = c_sec.check_for_updates().await.unwrap_err();
            let uc_sec = err_sec.downcast_ref::<UpdateCheckError>().unwrap();
            assert_eq!(
                uc_sec.kind,
                UpdateCheckErrorKind::SecurityVerificationFailed,
                "security error `{expected_keyword}` must NOT be hidden by fallback 404: {uc_sec:?}"
            );
            assert!(uc_sec.is_security_alert());
            assert!(
                uc_sec.user_message.contains(expected_keyword),
                "expected `{expected_keyword}` in `{}`",
                uc_sec.user_message
            );
        }

        // 8. Empty public key returns clean `ConfigurationError`:
        let c_nopk = HotUpdateClient::new(UpdateClientConfig {
            current_version: "0.8.1".into(),
            platform_key: platform.clone(),
            trusted_pubkey_b64: String::new(),
            primary_base_url: format!("http://{a_404}"),
            custom_mirror_base_url: None,
            github_repo: None,
            config_dir: temp_cfg.path().to_path_buf(),
            connect_timeout: std::time::Duration::from_secs(1),
            read_timeout: std::time::Duration::from_secs(2),
            allow_loopback_http_for_test: true,
        })
        .unwrap();
        let err_nopk = c_nopk.check_for_updates().await.unwrap_err();
        let uc_nopk = err_nopk.downcast_ref::<UpdateCheckError>().unwrap();
        assert_eq!(uc_nopk.kind, UpdateCheckErrorKind::ConfigurationError);
        assert!(!uc_nopk.is_security_alert());

        // Reset anti-rollback state to clean baseline for remaining scenarios.
        save_update_state_in(
            temp_cfg.path(),
            &PersistedUpdateState {
                highest_seen_version: None,
                last_checked_unix_ms: 0,
            },
        )
        .unwrap();

        // 9. Root homepage redirect (`302 -> Location: http://{host}/` serving HTML) and
        //    benign redirect loop (`>6` hops on valid host) MUST NOT fire false-positive
        //    red SSRF security alerts!
        let l_root_redir = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a_root_redir = l_root_redir.local_addr().unwrap();
        let t_root_redir = tokio::spawn(async move {
            while let Ok((mut s, _)) = l_root_redir.accept().await {
                let mut buf = [0u8; 1024];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.contains("GET /latest.json") {
                    let resp = format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://{a_root_redir}/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                } else {
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 29\r\nConnection: close\r\n\r\n<!doctype html><html></html>\n",
                        )
                        .await;
                }
            }
        });

        let l_loop = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a_loop = l_loop.local_addr().unwrap();
        let t_loop = tokio::spawn(async move {
            while let Ok((mut s, _)) = l_loop.accept().await {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://{a_loop}/latest.json\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });

        // 9a. Homepage redirect (`/` -> HTML) alone classifies as `InvalidManifestResponse` (NOT security alert!)
        let c_root_redir = HotUpdateClient::new(UpdateClientConfig {
            current_version: "0.8.1".into(),
            platform_key: platform.clone(),
            trusted_pubkey_b64: trusted_keys.public_key_b64.clone(),
            primary_base_url: format!("http://{a_root_redir}"),
            custom_mirror_base_url: None,
            github_repo: None,
            config_dir: temp_cfg.path().to_path_buf(),
            connect_timeout: std::time::Duration::from_secs(1),
            read_timeout: std::time::Duration::from_secs(2),
            allow_loopback_http_for_test: true,
        })
        .unwrap();
        let err_root = c_root_redir.check_for_updates().await.unwrap_err();
        let uc_root = err_root.downcast_ref::<UpdateCheckError>().unwrap();
        assert_eq!(uc_root.kind, UpdateCheckErrorKind::InvalidManifestResponse);
        assert!(
            !uc_root.is_security_alert(),
            "homepage `/` redirect must NOT trigger SSRF security alert: {uc_root:?}"
        );

        // 9b. Redirect loop (>6 hops) on custom mirror + official 404 yields `NoPublishedManifest` (NOT security alert!)
        let c_loop_plus_404 = HotUpdateClient::new(UpdateClientConfig {
            current_version: "0.8.1".into(),
            platform_key: platform.clone(),
            trusted_pubkey_b64: trusted_keys.public_key_b64.clone(),
            primary_base_url: format!("http://{a_404}"),
            custom_mirror_base_url: Some(format!("http://{a_loop}")),
            github_repo: None,
            config_dir: temp_cfg.path().to_path_buf(),
            connect_timeout: std::time::Duration::from_secs(1),
            read_timeout: std::time::Duration::from_secs(2),
            allow_loopback_http_for_test: true,
        })
        .unwrap();
        let err_loop = c_loop_plus_404.check_for_updates().await.unwrap_err();
        let uc_loop = err_loop.downcast_ref::<UpdateCheckError>().unwrap();
        assert_eq!(uc_loop.kind, UpdateCheckErrorKind::NoPublishedManifest);
        assert!(!uc_loop.is_security_alert());

        // 10. Misconfigured user custom mirror returning HTML `200 OK` + official `404`
        //     surfaces `InvalidManifestResponse` pointing out `优选镜像源`!
        let c_bad_custom_html = HotUpdateClient::new(UpdateClientConfig {
            current_version: "0.8.1".into(),
            platform_key: platform.clone(),
            trusted_pubkey_b64: trusted_keys.public_key_b64.clone(),
            primary_base_url: format!("http://{a_404}"),
            custom_mirror_base_url: Some(format!("http://{a_html}")),
            github_repo: None,
            config_dir: temp_cfg.path().to_path_buf(),
            connect_timeout: std::time::Duration::from_secs(1),
            read_timeout: std::time::Duration::from_secs(2),
            allow_loopback_http_for_test: true,
        })
        .unwrap();
        let err_bad_custom = c_bad_custom_html.check_for_updates().await.unwrap_err();
        let uc_bad_custom = err_bad_custom.downcast_ref::<UpdateCheckError>().unwrap();
        assert_eq!(
            uc_bad_custom.kind,
            UpdateCheckErrorKind::InvalidManifestResponse
        );
        assert!(uc_bad_custom.user_message.contains("优选镜像源"));

        // 11. Lagging custom mirror (`UpToDate` v0.8.1) + official primary returning forged signature:
        //     MUST NOT allow the lagging custom mirror to mask an active attack on the official channel!
        let c_lag_vs_forged_official = HotUpdateClient::new(UpdateClientConfig {
            current_version: "0.8.1".into(),
            platform_key: platform.clone(),
            trusted_pubkey_b64: trusted_keys.public_key_b64.clone(),
            primary_base_url: format!("http://{a_forged}"),
            custom_mirror_base_url: Some(format!("http://{a_old_signed}")),
            github_repo: None,
            config_dir: temp_cfg.path().to_path_buf(),
            connect_timeout: std::time::Duration::from_secs(1),
            read_timeout: std::time::Duration::from_secs(2),
            allow_loopback_http_for_test: true,
        })
        .unwrap();
        let err_lag_forged = c_lag_vs_forged_official
            .check_for_updates()
            .await
            .unwrap_err();
        let uc_lag_forged = err_lag_forged.downcast_ref::<UpdateCheckError>().unwrap();
        assert_eq!(
            uc_lag_forged.kind,
            UpdateCheckErrorKind::SecurityVerificationFailed
        );
        assert!(uc_lag_forged.is_security_alert());

        // 12. Asset download failure when all mirrors simply return HTTP 522 / HTTP 404 (zero tamper)
        //     produces clean sync/unavailable wording without falsely claiming signature failure.
        let (clean_pk, clean_sk) = parse_pq_signing_key(&trusted_keys.seed_hex).unwrap();
        let clean_manifest = UpdateManifest::sign_new(
            "0.8.2",
            "2026-12-16T09:00:00Z".into(),
            "syncing assets".into(),
            vec![UnsignedAssetInput {
                platform: platform.clone(),
                artifact: "ApusDesk-0.8.2.bin".into(),
                urls: vec![
                    format!("http://{a_522}/releases/v0.8.2/ApusDesk-0.8.2.bin"),
                    format!("http://{a_404}/releases/v0.8.2/ApusDesk-0.8.2.bin"),
                ],
                sha256: sha256_hex(b"abcd"),
                size: 4,
            }],
            clean_pk,
            &clean_sk,
            true,
        )
        .unwrap();
        let pending_sync = VerifiedPendingUpdate {
            asset: clean_manifest.platforms.get(&platform).unwrap().clone(),
            manifest: clean_manifest,
            platform_key: platform,
            manifest_source_url: format!("http://{a_404}/latest.json"),
            gateway: None,
        };
        let dl_sync_err = c_no_rel
            .download_verified_asset(&pending_sync, &temp_cfg.path().join("sync_stage"), |_| {})
            .await
            .unwrap_err();
        let dl_sync_msg = format!("{dl_sync_err:#}");
        assert_eq!(
            dl_sync_msg,
            "更新包文件正在同步或下载源暂不可用，请稍后再试"
        );
        assert!(!dl_sync_msg.contains("签名"));
        assert!(!dl_sync_msg.contains("HTTP"));

        t_522.abort();
        t_404.abort();
        t_html.abort();
        t_ssrf.abort();
        t_forged.abort();
        t_old_signed.abort();
        t_root_redir.abort();
        t_loop.abort();
    }
}

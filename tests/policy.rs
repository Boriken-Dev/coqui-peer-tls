//! Profiles and policy: what each preset negotiates, what overrides restrict, and what is
//! reported as non-default. Run with `--all-features`.
#![cfg(all(feature = "generate", feature = "tokio"))]

mod support;
use std::sync::Arc;
use support::configs::{client_config_with, server_config_with};

use coqui_peer_tls::{
    Addressed, Built, Digest, Identity, PeerError, Pins, Policy, TlsVersion, Trust, asynch,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const ALPN: &[u8] = b"policy-test/1";

fn pinned(identity: &Identity) -> Trust {
    Trust::Pinned(Pins::fixed([identity.fingerprint()]))
}

/// A handshake and an echo between two built configurations.
async fn exchange(
    server_config: rustls::ServerConfig,
    client_config: rustls::ClientConfig,
) -> bool {
    let (near, far) = tokio::io::duplex(8192);
    let accepting = tokio::spawn(async move {
        let (mut stream, _) = asynch::accept(
            Arc::new(server_config),
            Addressed::new(far, ([192, 0, 2, 1], 1).into()),
        )
        .await
        .ok()?;
        let mut byte = [0u8; 4];
        stream.read_exact(&mut byte).await.ok()?;
        stream.write_all(&byte).await.ok()?;
        stream.flush().await.ok()
    });
    let dialed = async {
        let (mut stream, _) = asynch::dial(Arc::new(client_config), near).await.ok()?;
        stream.write_all(b"ping").await.ok()?;
        let mut back = [0u8; 4];
        stream.read_exact(&mut back).await.ok()
    }
    .await;
    accepting.await.unwrap().is_some() && dialed.is_some()
}

/// Runs a handshake and an echo over an in-memory stream between a server under
/// `server_policy` and a client under `client_policy`; the negotiated version and suite on
/// success.
async fn connect(
    server_policy: &Policy,
    client_policy: &Policy,
) -> Option<(rustls::ProtocolVersion, String)> {
    let (server, client) = (Identity::generate().unwrap(), Identity::generate().unwrap());
    let Built {
        config: server_config,
        ..
    } = server_config_with(&server, &pinned(&client), &[ALPN], server_policy).ok()?;
    let Built {
        config: client_config,
        ..
    } = client_config_with(&client, &pinned(&server), &[ALPN], client_policy).ok()?;
    let (near, far) = tokio::io::duplex(8192);
    let accepting = tokio::spawn(async move {
        let (mut stream, _) = asynch::accept(
            Arc::new(server_config),
            Addressed::new(far, ([192, 0, 2, 1], 1).into()),
        )
        .await
        .ok()?;
        let mut byte = [0u8; 4];
        stream.read_exact(&mut byte).await.ok()?;
        stream.write_all(&byte).await.ok()?;
        stream.flush().await.ok()?;
        Some(())
    });
    let dialed = async {
        let (mut stream, _) = asynch::dial(Arc::new(client_config), near).await.ok()?;
        stream.write_all(b"ping").await.ok()?;
        let mut back = [0u8; 4];
        stream.read_exact(&mut back).await.ok()?;
        let connection = stream.get_ref().1;
        let suite = connection.negotiated_cipher_suite()?;
        Some((
            connection.protocol_version()?,
            suite.suite().as_str().unwrap_or("?").to_owned(),
        ))
    }
    .await;
    let accepted = accepting.await.unwrap();
    accepted.and(dialed)
}

#[tokio::test]
async fn each_profile_builds_a_working_pair() {
    // A consumer's own profile is just a function returning a policy.
    let mut mine = Policy::modern();
    mine.pin_digests = vec![Digest::Sha256];
    for policy in [
        Policy::modern(),
        Policy::intermediate(),
        Policy::legacy(),
        mine,
    ] {
        let (version, _) = connect(&policy, &policy)
            .await
            .unwrap_or_else(|| panic!("{:?} pair failed", policy.tls_versions));
        assert_eq!(
            version,
            rustls::ProtocolVersion::TLSv1_3,
            "{:?}",
            policy.tls_versions
        );
    }
}

#[tokio::test]
async fn modern_is_tls13_only_and_the_default_also_speaks_tls12() {
    let modern = Policy::modern();
    let default = Policy::default();
    assert_eq!(default.tls_versions, [TlsVersion::V1_2, TlsVersion::V1_3]);
    let mut only_12 = default.clone();
    only_12.tls_versions = vec![TlsVersion::V1_2];
    // A client limited to 1.2 reaches a default server, over 1.2 and an AEAD suite.
    let (version, suite) = connect(&default, &only_12).await.expect("1.2 works");
    assert_eq!(version, rustls::ProtocolVersion::TLSv1_2);
    assert!(
        suite.contains("GCM") || suite.contains("CHACHA20"),
        "{suite}"
    );
    // Two default peers negotiate 1.3.
    let (version, _) = connect(&default, &default).await.expect("1.3 works");
    assert_eq!(version, rustls::ProtocolVersion::TLSv1_3);
    // A modern server refuses a 1.2-only client.
    assert!(connect(&modern, &only_12).await.is_none());
    // And a modern client cannot reach a server that only speaks 1.2.
    assert!(connect(&only_12, &modern).await.is_none());
}

#[tokio::test]
async fn cipher_suites_can_be_restricted_and_a_mismatch_fails() {
    let with = |suite: &str| {
        let mut policy = Policy::modern();
        policy.cipher_suites = Some(vec![suite.to_owned()]);
        policy
    };
    let aes = with("TLS13_AES_128_GCM_SHA256");
    let chacha = with("TLS13_CHACHA20_POLY1305_SHA256");
    let (_, suite) = connect(&aes, &aes).await.expect("matching suites");
    assert_eq!(suite, "TLS13_AES_128_GCM_SHA256");
    let (_, suite) = connect(&chacha, &chacha).await.expect("matching suites");
    assert_eq!(suite, "TLS13_CHACHA20_POLY1305_SHA256");
    assert!(connect(&aes, &chacha).await.is_none());
}

#[test]
fn unknown_suites_groups_and_versions_are_clear_errors_that_list_what_is_supported() {
    let mut policy = Policy::modern();
    policy.cipher_suites = Some(vec!["TLS_RSA_WITH_RC4_128_SHA".to_owned()]);
    let Err(PeerError::Policy(message)) = policy.crypto_provider() else {
        panic!("an unknown suite must be an error");
    };
    // The message names the position and lists what is supported; it does not quote the input.
    assert!(
        message.contains("cipher_suites[0]")
            && !message.contains("TLS_RSA_WITH_RC4_128_SHA")
            && message.contains("TLS13_AES_128_GCM_SHA256")
    );
    assert!(
        Policy::default()
            .supported_cipher_suites()
            .unwrap()
            .contains(&"TLS13_AES_256_GCM_SHA384".to_owned())
    );

    let mut policy = Policy::modern();
    policy.kx_groups = Some(vec!["nonsense".to_owned()]);
    assert!(matches!(
        policy.crypto_provider(),
        Err(PeerError::Policy(_))
    ));
    assert!(
        Policy::default()
            .supported_kx_groups()
            .unwrap()
            .contains(&"X25519".to_owned())
    );
    let mut policy = Policy::modern();
    policy.kx_groups = Some(vec!["X25519".to_owned()]);
    assert!(policy.crypto_provider().is_ok());

    // TLS 1.2 allowed but every allowed suite is a 1.3 one: 1.2 is dropped.
    let mut policy = Policy::intermediate();
    policy.cipher_suites = Some(vec!["TLS13_AES_128_GCM_SHA256".to_owned()]);
    let provider = policy.crypto_provider().unwrap();
    assert_eq!(provider.cipher_suites.len(), 1);
    // No suite left for any allowed version.
    let mut policy = Policy::modern();
    policy.cipher_suites = Some(vec!["TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256".to_owned()]);
    assert!(matches!(
        policy.crypto_provider(),
        Err(PeerError::Policy(_))
    ));

    let Err(PeerError::Policy(message)) = "1.1".parse::<TlsVersion>() else {
        panic!("TLS 1.1 must be an error");
    };
    assert!(message.contains("only TLS 1.2 and 1.3"));
    assert!("1.0".parse::<TlsVersion>().is_err());
    let mut empty = Policy::modern();
    empty.tls_versions.clear();
    assert!(empty.crypto_provider().is_err());
    let (server, client) = (Identity::generate().unwrap(), Identity::generate().unwrap());
    assert!(client_config_with(&client, &pinned(&server), &[ALPN], &empty).is_err());
}

#[tokio::test]
async fn a_sha1_pin_is_accepted_only_when_the_policy_allows_it() {
    let (server, client) = (Identity::generate().unwrap(), Identity::generate().unwrap());
    let sha1_pin = |identity: &Identity| {
        Trust::Pinned(Pins::fixed([Digest::Sha1.of(identity.certificate_der())]))
    };
    // Strict refuses to build with a SHA-1 pin, and names the digest.
    let strict = Policy::default();
    let Err(PeerError::Policy(message)) =
        server_config_with(&server, &sha1_pin(&client), &[ALPN], &strict)
    else {
        panic!("a sha1 pin must be refused under strict");
    };
    assert!(message.contains("sha1") && message.contains("sha256"));
    // Compatible refuses too; legacy accepts, and the handshake works.
    assert!(
        server_config_with(
            &server,
            &sha1_pin(&client),
            &[ALPN],
            &Policy::intermediate()
        )
        .is_err()
    );
    let legacy = Policy::legacy();
    let built = server_config_with(&server, &sha1_pin(&client), &[ALPN], &legacy).unwrap();
    assert!(
        built
            .non_defaults()
            .iter()
            .any(|w| w.setting == "pin_digests")
    );
    let server_config = built.config;
    let Built {
        config: client_config,
        ..
    } = client_config_with(&client, &sha1_pin(&server), &[ALPN], &legacy).unwrap();
    assert!(exchange(server_config, client_config).await);
    // A SHA-384 pin is fine under strict.
    let sha384 = Trust::Pinned(Pins::fixed([Digest::Sha384.of(client.certificate_der())]));
    assert!(server_config_with(&server, &sha384, &[ALPN], &strict).is_ok());
}

#[tokio::test]
async fn an_md5_pin_is_accepted_only_when_the_policy_lists_md5() {
    let (server, client) = (Identity::generate().unwrap(), Identity::generate().unwrap());
    let md5_pin = |identity: &Identity| {
        Trust::Pinned(Pins::fixed([Digest::Md5.of(identity.certificate_der())]))
    };
    // The default policies do not list md5, and name the digest.
    for policy in [Policy::default(), Policy::modern(), Policy::legacy()] {
        let Err(PeerError::Policy(message)) =
            server_config_with(&server, &md5_pin(&client), &[ALPN], &policy)
        else {
            panic!("an md5 pin must be refused by a policy that does not list md5");
        };
        assert!(message.contains("md5") && message.contains("sha256"));
    }
    let mut listing = Policy::default();
    listing.pin_digests.push(Digest::Md5);
    assert_eq!(settings(&listing), ["pin_digests"]);
    let built = server_config_with(&server, &md5_pin(&client), &[ALPN], &listing).unwrap();
    let Built {
        config: client_config,
        ..
    } = client_config_with(&client, &md5_pin(&server), &[ALPN], &listing).unwrap();
    assert!(exchange(built.config, client_config).await);
    // A fingerprint's text is read with the policy's digests too.
    let text = Digest::Md5.of(client.certificate_der()).canonical();
    assert!(matches!(
        Policy::default().parse_pin(&text),
        Err(PeerError::DigestNotAllowed(Digest::Md5))
    ));
    assert_eq!(
        listing.parse_pin(&text).unwrap(),
        Digest::Md5.of(client.certificate_der())
    );
    assert!(listing.parse_pin(&client.fingerprint().canonical()).is_ok());
    assert!(matches!(
        Policy::default().parse_pin("sha256:zz"),
        Err(PeerError::InvalidId)
    ));
}

fn settings(policy: &Policy) -> Vec<String> {
    policy
        .non_defaults()
        .into_iter()
        .map(|setting| setting.setting)
        .collect()
}

#[test]
fn non_default_settings_are_reported_as_plain_data() {
    assert!(Policy::default().non_defaults().is_empty());
    assert!(Policy::intermediate().non_defaults().is_empty());
    assert_eq!(settings(&Policy::modern()), ["tls_versions"]);
    assert_eq!(settings(&Policy::legacy()), ["pin_digests", "require_ems"]);
    let modern = Policy::modern().non_defaults();
    assert_eq!(
        (modern[0].value.to_string(), modern[0].default.to_string()),
        (
            "[TlsVersion(1.3)]".to_owned(),
            "[TlsVersion(1.2), TlsVersion(1.3)]".to_owned()
        )
    );
    // Against a baseline of the consumer's own, the difference is the other way.
    let against_modern = Policy::default().non_defaults_against(&Policy::modern());
    assert_eq!(against_modern.len(), 1);
    assert_eq!(
        (
            against_modern[0].setting.as_str(),
            against_modern[0].value.to_string(),
            against_modern[0].default.to_string()
        ),
        (
            "tls_versions",
            "[TlsVersion(1.2), TlsVersion(1.3)]".to_owned(),
            "[TlsVersion(1.3)]".to_owned()
        )
    );
    assert!(
        Policy::modern()
            .non_defaults_against(&Policy::modern())
            .is_empty()
    );
    let mut policy = Policy::legacy();
    policy.check_validity = false;
    policy.allow_chain_when_pinned = true;
    policy.allow_resumption = true;
    policy.waiting.per_source = 64;
    assert_eq!(
        settings(&policy),
        [
            "allow_chain_when_pinned",
            "allow_resumption",
            "check_validity",
            "pin_digests",
            "require_ems",
            "waiting.per_source"
        ]
    );
    // The builders hand the same list back.
    let (server, client) = (Identity::generate().unwrap(), Identity::generate().unwrap());
    let built = client_config_with(&client, &pinned(&server), &[ALPN], &policy).unwrap();
    assert_eq!(built.non_defaults(), policy.non_defaults());
}

/// Each setting, changed alone, reports itself by its key and nothing else.
#[test]
fn each_changed_key_reports_itself() {
    let changes: Vec<(&str, Policy)> = vec![
        ("tls_versions", {
            let mut policy = Policy::default();
            policy.tls_versions = vec![coqui_peer_tls::TlsVersion::V1_3];
            policy
        }),
        ("cipher_suites", {
            let mut policy = Policy::default();
            policy.cipher_suites = Some(vec!["TLS13_AES_256_GCM_SHA384".to_owned()]);
            policy
        }),
        ("kx_groups", {
            let mut policy = Policy::default();
            policy.kx_groups = Some(vec!["X25519".to_owned()]);
            policy
        }),
        ("cipher_profiles", {
            let mut policy = Policy::default();
            policy.cipher_profiles = vec![coqui_peer_tls::CipherProfile::Cnsa1];
            policy
        }),
        ("crypto", {
            let mut policy = Policy::default();
            policy.crypto = coqui_peer_tls::Crypto::AwsLc;
            policy
        }),
        ("pin_digests", {
            let mut policy = Policy::default();
            policy.pin_digests = vec![Digest::Sha256];
            policy
        }),
        ("check_validity", {
            let mut policy = Policy::default();
            policy.check_validity = false;
            policy
        }),
        ("allow_chain_when_pinned", {
            let mut policy = Policy::default();
            policy.allow_chain_when_pinned = true;
            policy
        }),
        ("allow_resumption", {
            let mut policy = Policy::default();
            policy.allow_resumption = true;
            policy
        }),
        ("require_ems", {
            let mut policy = Policy::default();
            policy.require_ems = false;
            policy
        }),
        ("waiting.per_source", {
            let mut policy = Policy::default();
            policy.waiting.per_source = 4;
            policy
        }),
        ("waiting.total", {
            let mut policy = Policy::default();
            policy.waiting.total = 5;
            policy
        }),
        ("waiting.rerecord", {
            let mut policy = Policy::default();
            policy.waiting.rerecord = core::time::Duration::from_secs(5);
            policy
        }),
    ];
    for (key, policy) in changes {
        assert_eq!(settings(&policy), [key], "{key}");
    }
    // Stricter and looser alike: a difference is a difference.
    let mut tighter = Policy::default();
    tighter.waiting.per_source = 4;
    assert_eq!(settings(&tighter), ["waiting.per_source"]);
}

#[tokio::test]
async fn validity_checking_can_be_switched_off_by_policy() {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut parameters = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    parameters.not_before = rcgen::date_time_ymd(2001, 1, 1);
    parameters.not_after = rcgen::date_time_ymd(2002, 1, 1);
    let certificate = parameters.self_signed(&key).unwrap();
    let expired =
        Identity::from_pem(&format!("{}{}", certificate.pem(), key.serialize_pem())).unwrap();
    let server = Identity::generate().unwrap();
    let run = |policy: Policy| {
        let (server, expired) = (server.clone(), expired.clone());
        async move {
            let server_config = server_config_with(&server, &pinned(&expired), &[ALPN], &policy)
                .unwrap()
                .config;
            let client_config = client_config_with(&expired, &pinned(&server), &[ALPN], &policy)
                .unwrap()
                .config;
            exchange(server_config, client_config).await
        }
    };
    assert!(!run(Policy::default()).await);
    let mut unchecked = Policy::modern();
    unchecked.check_validity = false;
    assert!(run(unchecked).await);
}

#[test]
fn the_extended_master_secret_is_required_unless_the_policy_says_otherwise() {
    assert!(!Policy::legacy().require_ems);
    for preset in [Policy::modern(), Policy::intermediate()] {
        assert!(preset.require_ems);
        assert!(
            !preset
                .non_defaults()
                .iter()
                .any(|non_default| non_default.setting == "require_ems")
        );
    }
    let mut loose = Policy::intermediate();
    loose.require_ems = false;
    assert!(
        loose
            .non_defaults()
            .iter()
            .any(|non_default| non_default.setting == "require_ems"
                && non_default.value.to_string() == "bool(false)")
    );
    let identity = Identity::generate().unwrap();
    let trust = pinned(&identity);
    for policy in [Policy::intermediate(), loose] {
        let client = client_config_with(&identity, &trust, &[b"x"], &policy).unwrap();
        let server = server_config_with(&identity, &trust, &[b"x"], &policy).unwrap();
        assert_eq!(client.config.require_ems, policy.require_ems);
        assert_eq!(server.config.require_ems, policy.require_ems);
    }
}

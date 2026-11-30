//! TLS raw public keys (RFC 7250): peers that authenticate with a bare `SubjectPublicKeyInfo`
//! pinned by its id, how they meet certificate peers, how the profiles treat them, and pairing
//! and rotation by key.
#![cfg(feature = "generate")]

mod support;
use std::sync::Arc;
use support::configs::{
    client_config_with, client_config_without_identity_with, flat, server_config_with,
};

use coqui_peer::Established;
use coqui_peer::Handshake;
use coqui_peer_tls::{
    CertificateType, CipherProfile, Identity, KeyAlgorithm, PeerError, Pins, Policy, Refusal,
    TlsHandshake, Trust, TrustStore, TrustStoreExt,
};
use rustls::{Connection, ProtocolVersion};

const ALPN: &[u8] = b"rpk-test/1";

/// The modern policy with raw public keys.
fn raw() -> Policy {
    let mut policy = Policy::modern();
    policy.certificate = CertificateType::RawPublicKey;
    policy
}

/// Pins `identity` by the id of its raw public key.
fn key_pin(identity: &Identity) -> Trust {
    Trust::Pinned(Pins::fixed([identity.public_key_fingerprint()]))
}

/// Pins `identity` by the id of its certificate.
fn certificate_pin(identity: &Identity) -> Trust {
    Trust::Pinned(Pins::fixed([identity.fingerprint()]))
}

/// What each side of an in-memory handshake ended with.
struct Outcome {
    client: Result<Established<Connection>, PeerError>,
    server: Result<Established<Connection>, PeerError>,
}

/// Drives two handshakes against each other until both finish or one fails, then carries the
/// failing side's alert to the other.
fn meet(mut client: TlsHandshake, mut server: TlsHandshake) -> Outcome {
    let (mut client_error, mut server_error) = (None, None);
    for _ in 0..16 {
        while let Some(bytes) = client.transmit().unwrap_or(None) {
            if server_error.is_none()
                && let Err(error) = server.receive(&bytes)
            {
                server_error = Some(error);
            }
        }
        while let Some(bytes) = server.transmit().unwrap_or(None) {
            if client_error.is_none()
                && let Err(error) = client.receive(&bytes)
            {
                client_error = Some(error);
            }
        }
        if (client.is_complete() && server.is_complete())
            || client_error.is_some()
            || server_error.is_some()
        {
            break;
        }
    }
    // The failing side's alert is queued after its error.
    while let Some(bytes) = server.transmit().unwrap_or(None) {
        if client_error.is_none()
            && let Err(error) = client.receive(&bytes)
        {
            client_error = Some(error);
        }
    }
    while let Some(bytes) = client.transmit().unwrap_or(None) {
        if server_error.is_none()
            && let Err(error) = server.receive(&bytes)
        {
            server_error = Some(error);
        }
    }
    Outcome {
        client: match client_error {
            Some(error) => Err(error),
            None => client.finish(),
        },
        server: match server_error {
            Some(error) => Err(error),
            None => server.finish(),
        },
    }
}

/// A client under `client_policy` (presenting `client`, verifying the server by `server_trust`)
/// meeting a server under `server_policy` (presenting `server`, requiring `client_trust`).
fn connect(
    (client_policy, client, server_trust): (&Policy, &Identity, &Trust),
    (server_policy, server, client_trust): (&Policy, &Identity, &Trust),
) -> Result<Outcome, PeerError> {
    let client_config = client_config_with(client, server_trust, &[ALPN], client_policy)?.config;
    let server_config = server_config_with(server, client_trust, &[ALPN], server_policy)?.config;
    Ok(meet(
        TlsHandshake::client(Arc::new(client_config))?,
        TlsHandshake::server(Arc::new(server_config), None)?,
    ))
}

fn refusal(result: &Result<Established<Connection>, PeerError>) -> Option<Refusal> {
    result.as_ref().err().and_then(PeerError::refusal)
}

#[test]
fn two_raw_key_peers_connect_and_know_each_other_by_their_key() {
    let (client, server) = (Identity::generate().unwrap(), Identity::generate().unwrap());
    let policy = raw();
    let outcome = connect(
        (&policy, &client, &key_pin(&server)),
        (&policy, &server, &key_pin(&client)),
    )
    .unwrap();
    let dialed = outcome.client.unwrap();
    let accepted = outcome.server.unwrap();
    // Each side is the id of the other's key, which is not the id of its certificate.
    assert_eq!(dialed.peer, server.public_key_fingerprint());
    assert_eq!(accepted.peer, client.public_key_fingerprint());
    assert_ne!(server.public_key_fingerprint(), server.fingerprint());
    // The key material is the key, stored under its own label.
    let key = dialed.key.as_ref().unwrap();
    assert_eq!(
        (key.method.as_str(), key.label.as_str()),
        ("tls", "PUBLIC KEY")
    );
    assert_eq!(key.bytes, server.public_key_der());
    assert_eq!(key.id(), server.public_key_fingerprint());
    assert_eq!(
        accepted.session.protocol_version(),
        Some(ProtocolVersion::TLSv1_3)
    );
}

#[test]
fn the_default_versions_offer_tls_13_alone_to_a_raw_key_peer() {
    // Intermediate lists TLS 1.2 and 1.3; rustls verifies a raw key in 1.3 only.
    let mut policy = Policy::default();
    policy.certificate = CertificateType::RawPublicKey;
    assert!(policy.tls_versions.len() > 1);
    let (client, server) = (Identity::generate().unwrap(), Identity::generate().unwrap());
    let outcome = connect(
        (&policy, &client, &key_pin(&server)),
        (&policy, &server, &key_pin(&client)),
    )
    .unwrap();
    let session = outcome.client.unwrap().session;
    assert_eq!(session.protocol_version(), Some(ProtocolVersion::TLSv1_3));
}

#[test]
fn a_policy_without_tls_13_cannot_use_raw_keys() {
    let mut policy = raw();
    policy.tls_versions = vec![coqui_peer_tls::TlsVersion::V1_2];
    let Err(PeerError::Policy(message)) = policy.check() else {
        panic!("a TLS 1.2 only policy cannot carry raw public keys");
    };
    assert!(message.contains("raw_public_key") && message.contains("TLS 1.3"));
}

#[test]
fn a_wrong_key_is_refused_by_either_side() {
    let (client, server, stranger) = (
        Identity::generate().unwrap(),
        Identity::generate().unwrap(),
        Identity::generate().unwrap(),
    );
    let policy = raw();

    // The server pins somebody else's key.
    let outcome = connect(
        (&policy, &client, &key_pin(&server)),
        (&policy, &server, &key_pin(&stranger)),
    )
    .unwrap();
    assert_eq!(refusal(&outcome.server), Some(Refusal::NotPinned));
    assert!(outcome.client.is_err());

    // The client pins somebody else's key.
    let outcome = connect(
        (&policy, &client, &key_pin(&stranger)),
        (&policy, &server, &key_pin(&client)),
    )
    .unwrap();
    assert_eq!(refusal(&outcome.client), Some(Refusal::NotPinned));
    assert!(outcome.server.is_err());
}

#[test]
fn a_certificate_pin_does_not_pin_the_key_inside_it() {
    let (client, server) = (Identity::generate().unwrap(), Identity::generate().unwrap());
    let policy = raw();
    let outcome = connect(
        (&policy, &client, &key_pin(&server)),
        (&policy, &server, &certificate_pin(&client)),
    )
    .unwrap();
    assert_eq!(refusal(&outcome.server), Some(Refusal::NotPinned));
    assert!(outcome.client.is_err());
}

#[test]
fn an_x509_peer_and_a_raw_key_peer_refuse_each_other_by_name() {
    let (client, server) = (Identity::generate().unwrap(), Identity::generate().unwrap());
    let (raw, x509) = (raw(), Policy::modern());
    // The pins are the right ones for each type; only the types differ.
    let raw_trust = |identity: &Identity| key_pin(identity);

    // A raw-key client dials a certificate server.
    let outcome = connect(
        (&raw, &client, &raw_trust(&server)),
        (&x509, &server, &certificate_pin(&client)),
    )
    .unwrap();
    assert!(outcome.client.is_err() && outcome.server.is_err());
    assert_eq!(refusal(&outcome.server), Some(Refusal::CertificateType));

    // A certificate client dials a raw-key server.
    let outcome = connect(
        (&x509, &client, &certificate_pin(&server)),
        (&raw, &server, &raw_trust(&client)),
    )
    .unwrap();
    assert!(outcome.client.is_err() && outcome.server.is_err());
    assert_eq!(refusal(&outcome.server), Some(Refusal::CertificateType));

    // A server that wants a raw-key client and gets one that presents none.
    let server_config = server_config_with(&server, &key_pin(&client), &[ALPN], &raw)
        .unwrap()
        .config;
    let client_config = client_config_without_identity_with(&key_pin(&server), &[ALPN], &raw)
        .unwrap()
        .config;
    let outcome = meet(
        TlsHandshake::client(Arc::new(client_config)).unwrap(),
        TlsHandshake::server(Arc::new(server_config), None).unwrap(),
    );
    assert!(outcome.client.is_err() && outcome.server.is_err());
}

#[test]
fn a_raw_key_server_without_client_keys_serves_a_raw_key_client_that_presents_none() {
    use coqui_peer_tls::{ClientAuth, ServerBuilder};
    let server = Identity::generate().unwrap();
    let policy = raw();
    let server_config = ServerBuilder::new()
        .identity(&server)
        .client_auth(ClientAuth::None)
        .alpn(support::configs::alpns(&[ALPN]))
        .policy(policy.clone())
        .build()
        .map_err(flat)
        .unwrap()
        .config;
    let client_config = client_config_without_identity_with(&key_pin(&server), &[ALPN], &policy)
        .unwrap()
        .config;
    let mut outcome = meet(
        TlsHandshake::client(Arc::new(client_config)).unwrap(),
        TlsHandshake::server(Arc::new(server_config), None).unwrap(),
    );
    assert_eq!(
        outcome.client.as_mut().unwrap().peer,
        server.public_key_fingerprint()
    );
    // No client authentication: the server's `finish` has no peer to name.
    assert!(outcome.server.is_err());
}

#[test]
fn trust_that_needs_a_certificate_is_refused_for_raw_keys() {
    let policy = raw();
    #[cfg_attr(not(feature = "ca"), expect(unused_mut))]
    let mut trusts = vec![Trust::Roots(coqui_peer_tls::Roots::bundle_file(
        "roots.pem",
    ))];
    #[cfg(feature = "ca")]
    trusts.push(Trust::Ca(coqui_peer_tls::CaPolicy::new("ca.pem")));
    for trust in trusts {
        let Err(PeerError::Policy(message)) =
            coqui_peer_tls::PeerServerVerifier::new(&trust, &policy).map(|_| ())
        else {
            panic!("a raw key has no chain for {trust:?} to check");
        };
        assert!(message.contains("raw_public_key"), "{message}");
    }
}

#[test]
fn a_store_pins_raw_keys_records_a_stranger_and_accepts_it_by_its_key() {
    let directory = tempfile::tempdir().unwrap();
    let store = TrustStore::open(directory.path()).unwrap();
    let (client, server) = (Identity::generate().unwrap(), Identity::generate().unwrap());
    let policy = raw();
    let store_trust = Trust::Pinned(Pins::store(store.clone()));
    let source = "192.0.2.9:5000".parse().unwrap();
    let server_config = Arc::new(
        server_config_with(&server, &store_trust, &[ALPN], &policy)
            .unwrap()
            .config,
    );
    let client_config = Arc::new(
        client_config_with(&client, &key_pin(&server), &[ALPN], &policy)
            .unwrap()
            .config,
    );

    // A key nobody accepted is refused, after it proved it holds the key, and waits.
    let outcome = meet(
        TlsHandshake::client(Arc::clone(&client_config)).unwrap(),
        TlsHandshake::server(Arc::clone(&server_config), Some(source)).unwrap(),
    );
    assert_eq!(refusal(&outcome.server), Some(Refusal::NotAccepted));
    let waiting = store.waiting().unwrap();
    assert_eq!(waiting.len(), 1);
    assert_eq!(waiting[0].id, client.public_key_fingerprint());
    assert_eq!(waiting[0].source, Some(source));
    let key = store.waiting_key(&client.public_key_fingerprint()).unwrap();
    assert_eq!(
        (key.method.as_str(), key.label.as_str()),
        ("tls", "PUBLIC KEY")
    );
    assert_eq!(key.bytes, client.public_key_der());

    // The operator accepts it by id; the same client now connects.
    store.accept(&client.public_key_fingerprint()).unwrap();
    let outcome = meet(
        TlsHandshake::client(Arc::clone(&client_config)).unwrap(),
        TlsHandshake::server(Arc::clone(&server_config), Some(source)).unwrap(),
    );
    assert_eq!(
        outcome.server.unwrap().peer,
        client.public_key_fingerprint()
    );
    outcome.client.unwrap();
}

#[test]
fn a_stored_certificate_does_not_admit_a_raw_key_and_a_stored_key_not_a_certificate() {
    let directory = tempfile::tempdir().unwrap();
    let store = TrustStore::open(directory.path()).unwrap();
    let (client, server) = (Identity::generate().unwrap(), Identity::generate().unwrap());
    store.accept_certificate(client.certificate_der()).unwrap();
    let store_trust = Trust::Pinned(Pins::store(store.clone()));
    let policy = raw();
    let outcome = connect(
        (&policy, &client, &key_pin(&server)),
        (&policy, &server, &store_trust),
    )
    .unwrap();
    assert_eq!(refusal(&outcome.server), Some(Refusal::NotAccepted));

    // And the other way: an accepted key is no certificate.
    let directory = tempfile::tempdir().unwrap();
    let store = TrustStore::open(directory.path()).unwrap();
    store.accept_public_key(client.public_key_der()).unwrap();
    let store_trust = Trust::Pinned(Pins::store(store));
    let x509 = Policy::modern();
    let outcome = connect(
        (&x509, &client, &certificate_pin(&server)),
        (&x509, &server, &store_trust),
    )
    .unwrap();
    assert_eq!(refusal(&outcome.server), Some(Refusal::NotAccepted));
}

#[test]
fn the_certificate_type_is_a_policy_setting_with_a_text_form() {
    assert_eq!(CertificateType::default(), CertificateType::X509);
    for kind in [CertificateType::X509, CertificateType::RawPublicKey] {
        assert_eq!(kind.as_str().parse::<CertificateType>().unwrap(), kind);
    }
    assert!(matches!(
        "pgp".parse::<CertificateType>(),
        Err(PeerError::Policy(message)) if message.contains("raw_public_key")
    ));
    for preset in [Policy::modern(), Policy::intermediate(), Policy::legacy()] {
        assert_eq!(preset.certificate, CertificateType::X509);
        assert!(
            preset
                .non_defaults()
                .iter()
                .all(|entry| entry.setting != "certificate")
        );
    }
    let policy = raw();
    assert!(
        policy
            .non_defaults()
            .iter()
            .any(|entry| entry.setting == "certificate")
    );
}

#[test]
fn a_certificate_peer_reports_a_certificate_and_a_key_peer_a_key() {
    let identity = Identity::generate().unwrap();
    assert!(!identity.peer_identity().is_raw_public_key());
    assert!(identity.raw_peer_identity().is_raw_public_key());
    assert_eq!(
        identity.raw_peer_identity().fingerprint,
        identity.public_key_fingerprint()
    );
    // The key is the certificate's own.
    let (_, certificate) = x509_parser::parse_x509_certificate(identity.certificate_der()).unwrap();
    assert_eq!(
        certificate.tbs_certificate.subject_pki.raw,
        identity.public_key_der()
    );
}

#[test]
fn cnsa_1_takes_a_p384_raw_key_and_refuses_a_p256_one() {
    let mut policy = raw();
    policy.cipher_profiles = vec![CipherProfile::Cnsa1];
    let p384 = || {
        Identity::builder()
            .key_algorithm(KeyAlgorithm::P384)
            .generate()
            .unwrap()
    };
    let (client, server) = (p384(), p384());
    let outcome = connect(
        (&policy, &client, &key_pin(&server)),
        (&policy, &server, &key_pin(&client)),
    )
    .unwrap();
    let dialed = outcome.client.unwrap();
    assert_eq!(
        dialed
            .session
            .negotiated_cipher_suite()
            .map(|suite| suite.suite()),
        Some(rustls::CipherSuite::TLS13_AES_256_GCM_SHA384)
    );
    outcome.server.unwrap();

    // The default P-256 key cannot sign under the profile, as a certificate with it cannot.
    let p256 = Identity::generate().unwrap();
    let outcome = connect(
        (&policy, &client, &key_pin(&p256)),
        (&policy, &p256, &key_pin(&client)),
    )
    .unwrap();
    assert!(outcome.client.is_err() && outcome.server.is_err());
}

#[cfg(feature = "aws-lc")]
#[test]
fn cnsa_2_takes_an_ml_dsa_87_raw_key_and_refuses_a_p384_one() {
    let mut policy = raw();
    policy.cipher_profiles = vec![CipherProfile::Cnsa2];
    policy.crypto = coqui_peer_tls::Crypto::AwsLc;
    let generate = |algorithm| {
        Identity::builder()
            .key_algorithm(algorithm)
            .generate()
            .unwrap()
    };
    let (client, server) = (
        generate(KeyAlgorithm::MlDsa87),
        generate(KeyAlgorithm::MlDsa87),
    );
    let outcome = connect(
        (&policy, &client, &key_pin(&server)),
        (&policy, &server, &key_pin(&client)),
    )
    .unwrap();
    let dialed = outcome.client.unwrap();
    assert_eq!(
        dialed
            .session
            .negotiated_key_exchange_group()
            .map(|group| group.name()),
        Some(rustls::NamedGroup::MLKEM1024)
    );
    outcome.server.unwrap();

    let p384 = generate(KeyAlgorithm::P384);
    let outcome = connect(
        (&policy, &client, &key_pin(&p384)),
        (&policy, &p384, &key_pin(&client)),
    )
    .unwrap();
    assert!(outcome.client.is_err() && outcome.server.is_err());
}

#[cfg(feature = "pin")]
mod pairing {
    use std::net::{TcpListener, TcpStream};
    use std::thread;

    use super::*;
    use coqui_peer_tls::pair::{Pairing, PairingDesk};
    use coqui_peer_tls::{
        InvitationOptions, PairConfig, ResponderTrust, accept, dial, pair_accept, pair_dial, random,
    };

    #[test]
    fn an_invitation_pairs_raw_keys_and_a_reconnect_is_by_the_stored_pin() {
        let (server_dir, client_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let server_store = TrustStore::open(server_dir.path()).unwrap();
        let client_store = TrustStore::open(client_dir.path()).unwrap();
        let (server, client) = (Identity::generate().unwrap(), Identity::generate().unwrap());
        let desk = PairingDesk::builder().random(random()).build().unwrap();
        let mut config = PairConfig::default();
        config.policy = raw();
        let invitation = server_store
            .invite(&random(), InvitationOptions::default(), "laptop")
            .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let served = {
            let (identity, store, desk, config) = (
                server.clone(),
                server_store.clone(),
                desk.clone(),
                config.clone(),
            );
            thread::spawn(move || {
                let (socket, _) = listener.accept().unwrap();
                pair_accept(socket, &identity, &store, &desk, &config)
            })
        };
        // The inviter is pinned by the id of its key.
        let pairing = Pairing::invitation(server.public_key_fingerprint(), invitation.secret);
        let dialed = pair_dial(
            TcpStream::connect(address).unwrap(),
            &client,
            pairing,
            &ResponderTrust::Unverified,
            &config,
        )
        .unwrap()
        .finish(&client_store)
        .unwrap();
        let accepted = served.join().unwrap().unwrap();

        // Each side recorded the other's SubjectPublicKeyInfo, under its label.
        for (paired, bytes) in [
            (&dialed, server.public_key_der()),
            (&accepted, client.public_key_der()),
        ] {
            assert_eq!(paired.peer.label, "PUBLIC KEY");
            assert_eq!(paired.peer.bytes, bytes);
        }
        let key = client_store
            .accepted_key(&server.public_key_fingerprint())
            .unwrap();
        assert_eq!(key.label, "PUBLIC KEY");
        assert!(
            server_store
                .accepted_key(&client.public_key_fingerprint())
                .is_some()
        );

        // A reconnect pinned by the stores, with raw keys both ways.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server_config = server_config_with(
            &server,
            &Trust::Pinned(Pins::store(server_store)),
            &[ALPN],
            &raw(),
        )
        .unwrap()
        .config;
        let served = thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            accept(Arc::new(server_config), socket).map(|(_, peer)| peer)
        });
        let client_config = client_config_with(
            &client,
            &Trust::Pinned(Pins::store(client_store)),
            &[ALPN],
            &raw(),
        )
        .unwrap()
        .config;
        let (_, server_peer) = dial(
            Arc::new(client_config),
            TcpStream::connect(address).unwrap(),
        )
        .unwrap();
        assert_eq!(server_peer.fingerprint, server.public_key_fingerprint());
        assert!(server_peer.is_raw_public_key());
        assert_eq!(
            served.join().unwrap().unwrap().fingerprint,
            client.public_key_fingerprint()
        );
    }

    #[test]
    fn a_rotation_announces_the_successor_by_its_key() {
        let directory = tempfile::tempdir().unwrap();
        let store = TrustStore::open(directory.path()).unwrap();
        let (current, successor) = (Identity::generate().unwrap(), Identity::generate().unwrap());
        store.accept_public_key(current.public_key_der()).unwrap();
        let mut wire = Vec::new();
        coqui_peer_tls::announce_as(&mut wire, &successor, CertificateType::RawPublicKey).unwrap();
        let id = coqui_peer_tls::receive_announcement(
            &mut wire.as_slice(),
            &store,
            &current.raw_peer_identity(),
        )
        .unwrap();
        assert_eq!(id, successor.public_key_fingerprint());
    }
}

#[cfg(feature = "tokio")]
mod one_port {
    use super::*;
    use coqui_peer_tls::{Addressed, asynch, offers_raw_public_key};
    use rustls::ServerConfig;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    /// A server on one port serves both types: it picks its configuration from what the
    /// `ClientHello` offers.
    #[tokio::test]
    async fn a_server_picks_its_configuration_by_the_certificate_types_the_client_offers() {
        let (server, raw_client, x509_client) = (
            Identity::generate().unwrap(),
            Identity::generate().unwrap(),
            Identity::generate().unwrap(),
        );
        let (raw_policy, x509_policy) = (raw(), Policy::modern());
        let raw_server: Arc<ServerConfig> = Arc::new(
            server_config_with(&server, &key_pin(&raw_client), &[ALPN], &raw_policy)
                .unwrap()
                .config,
        );
        let x509_server: Arc<ServerConfig> = Arc::new(
            server_config_with(
                &server,
                &certificate_pin(&x509_client),
                &[ALPN],
                &x509_policy,
            )
            .unwrap()
            .config,
        );
        let source = "192.0.2.9:5000".parse().unwrap();

        for (identity, trust, policy, expected) in [
            (&raw_client, key_pin(&server), &raw_policy, true),
            (&x509_client, certificate_pin(&server), &x509_policy, false),
        ] {
            let (near, far) = duplex(16 * 1024);
            let (raw_server, x509_server) = (Arc::clone(&raw_server), Arc::clone(&x509_server));
            let serving = tokio::spawn(async move {
                let (mut stream, peer) =
                    asynch::accept_with(Addressed::new(far, source), |hello| {
                        if offers_raw_public_key(hello) {
                            raw_server
                        } else {
                            x509_server
                        }
                    })
                    .await
                    .unwrap();
                let mut byte = [0u8; 1];
                stream.read_exact(&mut byte).await.unwrap();
                peer
            });
            let config = client_config_with(identity, &trust, &[ALPN], policy)
                .unwrap()
                .config;
            let (mut stream, peer) = asynch::dial(Arc::new(config), near).await.unwrap();
            stream.write_all(b"x").await.unwrap();
            stream.flush().await.unwrap();
            assert_eq!(peer.is_raw_public_key(), expected);
            let served = serving.await.unwrap();
            assert_eq!(served.is_raw_public_key(), expected);
            assert_eq!(
                served.fingerprint,
                if expected {
                    identity.public_key_fingerprint()
                } else {
                    identity.fingerprint()
                }
            );
        }
    }
}

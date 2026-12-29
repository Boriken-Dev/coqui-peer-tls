//! What a refused peer is told over real sockets, whatever it had written and not yet had read.
//! A socket closed with bytes unread resets the connection, and on Windows the reset throws away
//! an alert or a refusal already received.
#![cfg(feature = "generate")]

mod support;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};
use support::configs::{client_config, server_config};

use coqui_peer::Handshake;
use coqui_peer_tls::{
    Addressed, Identity, Linger, PeerError, Pins, Refusal, Refused, TlsHandshake, Trust, accept,
    accept_or_return, dial, linger,
};
use rustls::{AlertDescription, ClientConfig, ClientConnection, ServerConfig, StreamOwned};

const ALPN: &[u8] = b"linger-test/1";

/// More than a client's handshake flight and less than a server reads before it gives up.
const BLOCK: usize = 32 * 1024;

const RUNS: usize = 200;

/// A server that refuses every client but itself, and a client it refuses.
fn refusing() -> (Arc<ServerConfig>, Arc<ClientConfig>) {
    let server = Identity::generate().unwrap();
    let client = Identity::generate().unwrap();
    let trust = Trust::Pinned(Pins::fixed([server.fingerprint()]));
    let accepting = server_config(&server, &trust, &[ALPN]).unwrap();
    let dialling = client_config(&client, &Trust::AnyWithKeyProof, &[ALPN]).unwrap();
    (Arc::new(accepting), Arc::new(dialling))
}

/// Dials, writes [`BLOCK`] bytes straight after the handshake and only then reads: `Err` with
/// what the read said, when it was not the alert.
fn write_then_read(address: SocketAddr, config: &Arc<ClientConfig>) -> Result<(), String> {
    let socket = TcpStream::connect(address).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    let (mut stream, _) = dial(config.clone(), socket).map_err(|error| format!("{error:?}"))?;
    // The write may fail where the read still has the alert; the read is what a caller is told.
    let _ = stream.write_all(&vec![7u8; BLOCK]);
    let mut byte = [0u8; 1];
    let error = match stream.read(&mut byte) {
        Ok(read) => return Err(format!("read {read} bytes")),
        Err(error) => error,
    };
    match error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
    {
        Some(rustls::Error::AlertReceived(AlertDescription::CertificateUnknown)) => Ok(()),
        _ => Err(format!("{error:?}")),
    }
}

/// Runs [`write_then_read`] [`RUNS`] times and counts those not told.
fn all_told(address: SocketAddr, config: &Arc<ClientConfig>) {
    let untold: Vec<String> = (0..RUNS)
        .filter_map(|_| write_then_read(address, config).err())
        .collect();
    assert!(
        untold.is_empty(),
        "{} of {RUNS} did not get the alert, the first: {}",
        untold.len(),
        untold[0]
    );
}

#[test]
fn a_refused_client_that_writes_first_is_still_told() {
    let (config, client) = refusing();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let served = thread::spawn(move || {
        for _ in 0..RUNS {
            let (socket, _) = listener.accept().unwrap();
            let refused = accept(config.clone(), socket).map(|_| ()).unwrap_err();
            assert_eq!(refused.refusal(), Some(Refusal::NotPinned));
        }
    });
    all_told(address, &client);
    served.join().unwrap();
}

/// The bytes a handshake has to send.
fn to_send(handshake: &mut TlsHandshake) -> Vec<u8> {
    let mut bytes = Vec::new();
    while let Some(more) = handshake.transmit().unwrap() {
        bytes.extend_from_slice(&more);
    }
    bytes
}

/// A host that drives [`TlsHandshake`] itself, up to the refusal: the alert is sent.
fn refuse_by_hand(config: Arc<ServerConfig>, socket: &mut TcpStream) {
    let mut handshake = TlsHandshake::server(config, socket.peer_addr().ok()).unwrap();
    let mut buffer = [0u8; 4096];
    loop {
        let read = socket.read(&mut buffer).unwrap();
        assert_ne!(read, 0, "the client left before it was refused");
        let received = handshake.receive(&buffer[..read]);
        socket.write_all(&to_send(&mut handshake)).unwrap();
        if let Err(error) = received {
            assert_eq!(error.refusal(), Some(Refusal::NotPinned));
            return;
        }
    }
}

#[test]
fn a_host_that_drives_the_handshake_tells_a_client_that_writes_first() {
    let (config, client) = refusing();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let served = thread::spawn(move || {
        for _ in 0..RUNS {
            let (mut socket, _) = listener.accept().unwrap();
            refuse_by_hand(config.clone(), &mut socket);
            linger(socket, Linger::default());
        }
    });
    all_told(address, &client);
    served.join().unwrap();
}

#[test]
fn a_host_lingers_within_the_limits_it_gives() {
    for (limits, least, below) in [
        (limits(Duration::from_millis(300)), 250, 20_000),
        (Linger::NONE, 0, 900),
    ] {
        let (config, dialling) = refusing();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (release, client) = holding();
        let client = thread::spawn(move || client(dial_refusing(address, dialling)));
        let (mut socket, _) = listener.accept().unwrap();
        refuse_by_hand(config, &mut socket);
        let start = Instant::now();
        linger(socket, limits);
        let took = start.elapsed();
        assert!(
            took >= Duration::from_millis(least) && took < Duration::from_millis(below),
            "{took:?}"
        );
        release.send(()).unwrap();
        client.join().unwrap();
    }
}

#[cfg(feature = "tokio")]
mod tokio_streams {
    use super::*;
    use coqui_peer_tls::asynch;

    /// Which async function the server accepts with.
    #[derive(Clone, Copy)]
    enum With {
        Config,
        Hello,
    }

    async fn serve_and_dial(with: With) {
        let (config, client) = refusing();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let served = tokio::spawn(async move {
            for _ in 0..RUNS {
                let (socket, _) = listener.accept().await.unwrap();
                let accepted = match with {
                    With::Config => asynch::accept(config.clone(), socket).await,
                    With::Hello => asynch::accept_with(socket, |_| config.clone()).await,
                };
                let refused = accepted.map(|_| ()).unwrap_err();
                assert_eq!(refused.refusal(), Some(Refusal::NotPinned));
            }
        });
        tokio::task::spawn_blocking(move || all_told(address, &client))
            .await
            .unwrap();
        served.await.unwrap();
    }

    #[tokio::test]
    async fn async_a_refused_client_that_writes_first_is_still_told() {
        serve_and_dial(With::Config).await;
    }

    #[tokio::test]
    async fn async_a_client_refused_after_its_hello_is_still_told() {
        serve_and_dial(With::Hello).await;
    }

    async fn refuse_by_hand(config: Arc<ServerConfig>, socket: &mut tokio::net::TcpStream) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mut handshake = TlsHandshake::server(config, socket.peer_addr().ok()).unwrap();
        let mut buffer = [0u8; 4096];
        loop {
            let read = socket.read(&mut buffer).await.unwrap();
            assert_ne!(read, 0, "the client left before it was refused");
            let received = handshake.receive(&buffer[..read]);
            socket.write_all(&to_send(&mut handshake)).await.unwrap();
            if let Err(error) = received {
                assert_eq!(error.refusal(), Some(Refusal::NotPinned));
                return;
            }
        }
    }

    #[tokio::test]
    async fn async_a_host_that_drives_the_handshake_tells_a_client_that_writes_first() {
        let (config, client) = refusing();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let served = tokio::spawn(async move {
            for _ in 0..RUNS {
                let (mut socket, _) = listener.accept().await.unwrap();
                refuse_by_hand(config.clone(), &mut socket).await;
                asynch::linger(socket, Linger::default()).await;
            }
        });
        tokio::task::spawn_blocking(move || all_told(address, &client))
            .await
            .unwrap();
        served.await.unwrap();
    }

    #[test]
    fn async_lingering_needs_a_timer_and_not_lingering_does_not() {
        for (limits, panics) in [(Linger::default(), true), (Linger::NONE, false)] {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap();
            let (io, _other) = tokio::io::duplex(64);
            let lingering = std::panic::AssertUnwindSafe(|| {
                runtime.block_on(asynch::linger(io, limits));
            });
            assert_eq!(std::panic::catch_unwind(lingering).is_err(), panics);
        }
    }

    /// Else the first stranger refused would choose when the server panics.
    #[test]
    fn async_without_a_timer_any_connection_panics() {
        for with in [With::Config, With::Hello] {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap();
            let (config, _) = refusing();
            let (io, client) = tokio::io::duplex(64);
            // Gone before it said a word, so nothing is refused and nothing lingers.
            drop(client);
            let io = Addressed::new(io, "192.0.2.1:9".parse().unwrap());
            let accepting = std::panic::AssertUnwindSafe(|| {
                runtime.block_on(async {
                    match with {
                        With::Config => asynch::accept(config.clone(), io).await.map(|_| ()),
                        With::Hello => asynch::accept_with(io, |_| config.clone())
                            .await
                            .map(|_| ()),
                    }
                })
            });
            assert!(std::panic::catch_unwind(accepting).is_err());
        }
    }

    async fn given_back_async(
        with: With,
        client: impl FnOnce(Refusing) + Send + 'static,
    ) -> (
        asynch::Refused<tokio::net::TcpStream>,
        thread::JoinHandle<()>,
    ) {
        let (config, dialling) = refusing();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let client = thread::spawn(move || client(dial_refusing(address, dialling)));
        let (socket, _) = listener.accept().await.unwrap();
        let accepted = match with {
            With::Config => asynch::accept_or_return(config, socket).await,
            With::Hello => asynch::accept_with_or_return(socket, |_| config).await,
        };
        let refused = accepted.map(|_| ()).unwrap_err();
        assert_eq!(refused.error.refusal(), Some(Refusal::NotPinned));
        (refused, client)
    }

    async fn lingering_async(
        refused: asynch::Refused<tokio::net::TcpStream>,
        limits: Linger,
    ) -> Duration {
        let start = Instant::now();
        let error = refused.linger(limits).await;
        assert_eq!(error.refusal(), Some(Refusal::NotPinned));
        start.elapsed()
    }

    #[tokio::test]
    async fn async_a_client_that_never_closes_is_dropped_after_the_wait() {
        let (release, client) = holding();
        let (refused, client) = given_back_async(With::Config, client).await;
        let took = lingering_async(refused, limits(Duration::from_millis(300))).await;
        assert!(
            took >= Duration::from_millis(250) && took < Duration::from_secs(20),
            "{took:?}"
        );
        release.send(()).unwrap();
        client.join().unwrap();
    }

    #[tokio::test]
    async fn async_a_client_that_sends_without_end_is_dropped_at_the_most() {
        let (refused, client) = given_back_async(With::Config, sending_without_end).await;
        let took = lingering_async(refused, limits(Duration::from_secs(60))).await;
        assert!(took < Duration::from_secs(20), "{took:?}");
        client.join().unwrap();
    }

    #[tokio::test]
    async fn async_a_client_that_sends_now_and_then_is_dropped_at_the_one_deadline() {
        let (refused, client) = given_back_async(With::Hello, sending_now_and_then).await;
        let took = lingering_async(refused, limits(Duration::from_millis(500))).await;
        assert!(
            took >= Duration::from_millis(450) && took < Duration::from_secs(5),
            "{took:?}"
        );
        client.join().unwrap();
    }

    #[tokio::test]
    async fn async_no_limits_drop_at_once() {
        let (release, client) = holding();
        let (refused, client) = given_back_async(With::Config, client).await;
        let took = lingering_async(refused, Linger::NONE).await;
        assert!(took < Duration::from_millis(900), "{took:?}");
        release.send(()).unwrap();
        client.join().unwrap();
    }

    #[tokio::test]
    async fn async_the_stream_given_back_holds_what_the_client_sent() {
        use tokio::io::AsyncReadExt;

        for with in [With::Config, With::Hello] {
            let (send, client) = sending_later();
            let (refused, client) = given_back_async(with, client).await;
            let mut stream = refused.stream.expect("the stream");
            send.send(()).unwrap();
            let found = tokio::time::timeout(Duration::from_secs(20), async {
                loop {
                    let mut header = [0u8; 5];
                    stream.read_exact(&mut header).await.unwrap();
                    let length = u16::from_be_bytes([header[3], header[4]]);
                    let mut record = vec![0; usize::from(length)];
                    stream.read_exact(&mut record).await.unwrap();
                    if record.len() == LATER_RECORD {
                        break;
                    }
                }
            });
            found.await.expect("the client's record");
            client.join().unwrap();
        }
    }
}

/// The client's side of a connection the server refused.
type Refusing = StreamOwned<ClientConnection, TcpStream>;

fn dial_refusing(address: SocketAddr, config: Arc<ClientConfig>) -> Refusing {
    let socket = TcpStream::connect(address).unwrap();
    let timeout = Some(Duration::from_secs(20));
    socket.set_read_timeout(timeout).unwrap();
    socket.set_write_timeout(timeout).unwrap();
    dial(config, socket).unwrap().0
}

/// A client that keeps its connection open until the sender it gives is used or dropped.
fn holding() -> (mpsc::Sender<()>, impl FnOnce(Refusing) + Send + 'static) {
    let (release, held) = mpsc::channel::<()>();
    let client = move |stream: Refusing| {
        let _ = held.recv_timeout(Duration::from_secs(30));
        drop(stream);
    };
    (release, client)
}

/// Writes without a stop until the connection fails, for 30 seconds at most.
fn sending_without_end(mut stream: Refusing) {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(30) && stream.sock.write_all(&[0; 4096]).is_ok() {}
}

/// Writes a byte every 50 ms until the connection fails, for 10 seconds at most.
fn sending_now_and_then(mut stream: Refusing) {
    for _ in 0..200 {
        if stream.sock.write_all(&[0]).is_err() {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
}

fn limits(wait: Duration) -> Linger {
    let mut limits = Linger::default();
    limits.wait = wait;
    limits
}

/// A connection the blocking server refused and gave back, with `client` at the other end on a
/// thread of its own.
fn given_back(
    client: impl FnOnce(Refusing) + Send + 'static,
) -> (Refused<TcpStream>, thread::JoinHandle<()>) {
    let (config, dialling) = refusing();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let client = thread::spawn(move || client(dial_refusing(address, dialling)));
    let (socket, _) = listener.accept().unwrap();
    let refused = accept_or_return(config, socket).map(|_| ()).unwrap_err();
    assert_eq!(refused.error.refusal(), Some(Refusal::NotPinned));
    (refused, client)
}

/// How long lingering on `refused` takes.
fn lingering(refused: Refused<TcpStream>, limits: Linger) -> Duration {
    let start = Instant::now();
    assert_eq!(refused.linger(limits).refusal(), Some(Refusal::NotPinned));
    start.elapsed()
}

#[test]
fn a_client_that_never_closes_is_dropped_after_the_wait() {
    let (release, client) = holding();
    let (refused, client) = given_back(client);
    let took = lingering(refused, limits(Duration::from_millis(300)));
    assert!(
        took >= Duration::from_millis(250) && took < Duration::from_secs(20),
        "{took:?}"
    );
    release.send(()).unwrap();
    client.join().unwrap();
}

#[test]
fn a_client_that_sends_without_end_is_dropped_at_the_most() {
    let (refused, client) = given_back(sending_without_end);
    let took = lingering(refused, limits(Duration::from_secs(60)));
    assert!(took < Duration::from_secs(20), "{took:?}");
    client.join().unwrap();
}

#[test]
fn a_client_that_sends_now_and_then_is_dropped_at_the_one_deadline() {
    let (refused, client) = given_back(sending_now_and_then);
    let took = lingering(refused, limits(Duration::from_millis(500)));
    assert!(
        took >= Duration::from_millis(450) && took < Duration::from_secs(5),
        "{took:?}"
    );
    client.join().unwrap();
}

#[test]
fn no_limits_drop_at_once() {
    let mut no_bytes = limits(Duration::from_secs(60));
    no_bytes.most = 0;
    for none in [Linger::NONE, no_bytes] {
        let (release, client) = holding();
        let (refused, client) = given_back(client);
        let took = lingering(refused, none);
        assert!(took < Duration::from_millis(900), "{took:?}");
        release.send(()).unwrap();
        client.join().unwrap();
    }
}

#[test]
fn an_addressed_stream_lingers_only_when_it_is_told_it_can_half_close() {
    for half_close in [false, true] {
        let (config, dialling) = refusing();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (release, client) = holding();
        let client = thread::spawn(move || client(dial_refusing(address, dialling)));
        let (socket, source) = listener.accept().unwrap();
        let mut stream = Addressed::new(socket, source);
        let wait = if half_close {
            stream = stream.with_half_close();
            Duration::from_millis(300)
        } else {
            Duration::from_secs(60)
        };
        let refused = accept_or_return(config, stream).map(|_| ()).unwrap_err();
        let start = Instant::now();
        refused.linger(limits(wait));
        let took = start.elapsed();
        assert!(took < Duration::from_secs(20), "{took:?}");
        assert_eq!(took >= Duration::from_millis(250), half_close, "{took:?}");
        release.send(()).unwrap();
        client.join().unwrap();
    }
}

/// The bytes a client sends once refused, and the length of the TLS 1.3 record that holds them:
/// the content type and the tag of the AEAD are added.
const LATER: usize = 1000;
const LATER_RECORD: usize = LATER + 1 + 16;

/// A client that sends [`LATER`] bytes when told to and then reads the alert.
fn sending_later() -> (mpsc::Sender<()>, impl FnOnce(Refusing) + Send + 'static) {
    let (send, told) = mpsc::channel::<()>();
    let client = move |mut stream: Refusing| {
        told.recv_timeout(Duration::from_secs(30)).unwrap();
        stream.write_all(&[7; LATER]).unwrap();
        stream.flush().unwrap();
        let error = stream.read(&mut [0; 1]).unwrap_err();
        assert!(error.to_string().contains("CertificateUnknown"), "{error}");
    };
    (send, client)
}

#[test]
fn the_stream_given_back_holds_what_the_client_sent() {
    let (send, client) = sending_later();
    let (refused, client) = given_back(client);
    let mut stream = refused.stream.expect("the stream");
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    send.send(()).unwrap();
    loop {
        let mut header = [0u8; 5];
        stream.read_exact(&mut header).unwrap();
        let mut record = vec![0; usize::from(u16::from_be_bytes([header[3], header[4]]))];
        stream.read_exact(&mut record).unwrap();
        // What is left of the client's handshake flight may come first.
        if record.len() == LATER_RECORD {
            break;
        }
    }
    client.join().unwrap();
}

/// Pairing: the responder's last frame is a refusal, sent while the joiner's bytes are unread.
mod pairing {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::UNIX_EPOCH;

    use coqui_peer::storage::Memory;
    use coqui_peer::{read_frame, write_frame};
    use coqui_peer_tls::pair::{
        Channel, PairRefusal, Paired, Pairing, PairingDesk, PairingError, PairingJoiner, Shown,
    };
    use coqui_peer_tls::{
        Clock, EXPORTER_LABEL, PairConfig, ResponderTrust, TrustStore, certificate_key,
        pair_accept, pair_client_config, random,
    };

    /// A clock the test moves by hand.
    #[derive(Clone)]
    struct Hand(Arc<AtomicU64>);

    impl Hand {
        fn new() -> Self {
            Self(Arc::new(AtomicU64::new(1_800_000_000)))
        }

        fn clock(&self) -> Clock {
            let now = self.0.clone();
            Clock::from_fn(move || UNIX_EPOCH + Duration::from_secs(now.load(Ordering::SeqCst)))
        }
    }

    struct Responder {
        identity: Identity,
        store: TrustStore,
        desk: PairingDesk,
        hand: Hand,
    }

    fn responder() -> Responder {
        let hand = Hand::new();
        let store = TrustStore::builder()
            .storage(Memory::default())
            .clock(hand.clock())
            .build()
            .unwrap();
        let desk = PairingDesk::builder()
            .random(random())
            .clock(hand.clock())
            .build()
            .unwrap();
        Responder {
            identity: Identity::generate().unwrap(),
            store,
            desk,
            hand,
        }
    }

    type Served = thread::JoinHandle<Result<Paired, PeerError>>;

    /// Accepts one pairing connection on a thread, with the blocking or the async function.
    fn serve(responder: &Responder, asynchronous: bool) -> (SocketAddr, Served) {
        serve_with(responder, asynchronous, PairConfig::default())
    }

    fn serve_with(
        responder: &Responder,
        asynchronous: bool,
        config: PairConfig,
    ) -> (SocketAddr, Served) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (identity, store, desk) = (
            responder.identity.clone(),
            responder.store.clone(),
            responder.desk.clone(),
        );
        let served = thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            if !asynchronous {
                return pair_accept(socket, &identity, &store, &desk, &config);
            }
            #[cfg(feature = "tokio")]
            {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                runtime.block_on(async {
                    socket.set_nonblocking(true).unwrap();
                    let socket = tokio::net::TcpStream::from_std(socket).unwrap();
                    coqui_peer_tls::asynch::pair_accept(socket, &identity, &store, &desk, &config)
                        .await
                })
            }
            #[cfg(not(feature = "tokio"))]
            unreachable!("there is no async function without the feature")
        });
        (address, served)
    }

    /// A joiner driven by hand, so that it can write what the responder is not about to read.
    struct Joiner {
        tls: StreamOwned<ClientConnection, TcpStream>,
        joiner: PairingJoiner,
    }

    fn join(address: SocketAddr, server: &Identity, pairing: Pairing) -> Joiner {
        let client = Identity::generate().unwrap();
        let (config, name) = pair_client_config(
            &client,
            &pairing,
            &ResponderTrust::pinned(server.fingerprint()),
            &PairConfig::default(),
        )
        .unwrap();
        let socket = TcpStream::connect(address).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        let (tls, peer) = coqui_peer_tls::dial_named(Arc::new(config), name, socket).unwrap();
        let exporter = tls
            .conn
            .export_keying_material([0u8; 32], EXPORTER_LABEL, Some(&[]))
            .unwrap();
        let joiner = pairing
            .join(Channel {
                local: certificate_key(client.certificate_der()).unwrap(),
                remote: Some(certificate_key(&peer.certificate).unwrap()),
                verified: true,
                binding: Some(exporter.to_vec()),
            })
            .unwrap();
        Joiner { tls, joiner }
    }

    impl Joiner {
        fn send(&mut self) {
            while let Some(message) = self.joiner.transmit() {
                write_frame(&mut self.tls, &message).unwrap();
            }
        }

        fn take(&mut self) -> Result<(), PairingError> {
            let message = read_frame(&mut self.tls).expect("a message of the responder");
            self.joiner.receive(&message)
        }

        /// Writes bytes nobody is about to read.
        fn flood(&mut self) {
            // On a connection already reset the write fails; the read is what the test asks.
            let _ = self.tls.write_all(&vec![0u8; BLOCK]);
            let _ = self.tls.flush();
        }

        /// Writes on after the responder has answered, then reads, and expects `refusal`: a
        /// responder that closed without reading on has reset the connection by then.
        fn told(mut self, refusal: PairRefusal) {
            thread::sleep(Duration::from_millis(200));
            self.flood();
            thread::sleep(Duration::from_millis(200));
            let told = self.take();
            assert!(
                matches!(&told, Err(PairingError::Refused(given)) if *given == refusal),
                "{told:?}"
            );
        }
    }

    /// A device flow up to the code it shows, when the responder waits for the operator and
    /// reads nothing.
    fn showing(address: SocketAddr, server: &Identity) -> (Joiner, String) {
        let mut joiner = join(address, server, Pairing::device("tv"));
        let code = loop {
            joiner.send();
            joiner.take().unwrap();
            if let Some(Shown::UserCode { code, .. }) = joiner.joiner.shown() {
                break code.as_str().to_owned();
            }
        };
        joiner.send();
        (joiner, code)
    }

    fn denied(asynchronous: bool) {
        let responder = responder();
        let (address, served) = serve(&responder, asynchronous);
        let (mut joiner, code) = showing(address, &responder.identity);
        joiner.flood();
        let found = responder.desk.find_device("operator", &code).unwrap();
        responder.desk.deny(&found).unwrap();
        joiner.told(PairRefusal::Denied);
        let served = served.join().unwrap().unwrap_err();
        assert_eq!(served.pair_refusal(), Some(PairRefusal::Denied));
    }

    fn expired(asynchronous: bool) {
        let responder = responder();
        let (address, served) = serve(&responder, asynchronous);
        let (mut joiner, _) = showing(address, &responder.identity);
        joiner.flood();
        responder.hand.0.fetch_add(600, Ordering::SeqCst);
        responder.desk.sweep();
        joiner.told(PairRefusal::Expired);
        let served = served.join().unwrap().unwrap_err();
        assert_eq!(served.pair_refusal(), Some(PairRefusal::Expired));
    }

    /// The joiner's third message confirms its code; the responder answers a wrong one and ends.
    #[cfg(feature = "pin")]
    fn wrong_code(asynchronous: bool) {
        use coqui_peer_tls::pair::PinRole;

        let responder = responder();
        let shown = responder.desk.show_pin().unwrap();
        let (address, served) = serve(&responder, asynchronous);
        let mut joiner = join(
            address,
            &responder.identity,
            Pairing::pin(shown.pin, PinRole::Typed),
        );
        for _ in 0..2 {
            joiner.send();
            joiner.take().unwrap();
        }
        let mut message = joiner.joiner.transmit().unwrap();
        *message.last_mut().unwrap() ^= 1;
        // In one write, so that what follows the message is there when the responder reads it.
        let mut bytes = u32::try_from(message.len()).unwrap().to_be_bytes().to_vec();
        bytes.extend_from_slice(&message);
        bytes.resize(bytes.len() + BLOCK, 0);
        joiner.tls.write_all(&bytes).unwrap();
        joiner.tls.flush().unwrap();
        joiner.told(PairRefusal::WrongCode);
        let served = served.join().unwrap().unwrap_err();
        assert_eq!(served.pair_refusal(), Some(PairRefusal::WrongCode));
    }

    /// How long the responder takes to end after it denied a joiner that never closes.
    fn ending(asynchronous: bool, config: PairConfig) -> Duration {
        let responder = responder();
        let start = Instant::now();
        let (address, served) = serve_with(&responder, asynchronous, config);
        let (joiner, code) = showing(address, &responder.identity);
        let found = responder.desk.find_device("operator", &code).unwrap();
        responder.desk.deny(&found).unwrap();
        let served = served.join().unwrap().unwrap_err();
        assert_eq!(served.pair_refusal(), Some(PairRefusal::Denied));
        let took = start.elapsed();
        drop(joiner);
        took
    }

    /// The linger reads on until what is left of the pairing's timeout, not for its own wait;
    /// with none, not at all.
    fn capped(asynchronous: bool) {
        let mut config = PairConfig::default();
        config.timeout = Some(Duration::from_secs(3));
        config.linger.wait = Duration::from_secs(60);
        let took = ending(asynchronous, config);
        assert!(
            took >= Duration::from_millis(2500) && took < Duration::from_secs(30),
            "{took:?}"
        );

        let mut config = PairConfig::default();
        config.timeout = None;
        config.linger.wait = Duration::from_secs(60);
        config.linger.most = 0;
        let took = ending(asynchronous, config);
        assert!(took < Duration::from_secs(30), "{took:?}");
    }

    #[test]
    fn a_pairing_lingers_no_longer_than_its_timeout() {
        capped(false);
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn async_a_pairing_lingers_no_longer_than_its_timeout() {
        capped(true);
    }

    #[test]
    fn a_denied_device_is_told_whatever_it_had_in_flight() {
        denied(false);
    }

    #[test]
    fn an_expired_device_is_told_whatever_it_had_in_flight() {
        expired(false);
    }

    #[cfg(feature = "pin")]
    #[test]
    fn a_wrong_code_is_told_whatever_is_in_flight() {
        wrong_code(false);
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn async_a_denied_device_is_told_whatever_it_had_in_flight() {
        denied(true);
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn async_an_expired_device_is_told_whatever_it_had_in_flight() {
        expired(true);
    }

    #[cfg(all(feature = "tokio", feature = "pin"))]
    #[test]
    fn async_a_wrong_code_is_told_whatever_is_in_flight() {
        wrong_code(true);
    }
}

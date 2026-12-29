//! Reading on after a refusal. A socket closed with received bytes unread resets the
//! connection, and on Windows the reset throws away what the other side has received and not yet
//! read, the alert or refusal that says why.

use core::time::Duration;
use std::io::{self, Read};
use std::time::Instant;

use coqui_builder::Describe;

use crate::error::PeerError;
use crate::stream::PeerAddr;

/// How far a refused connection is read on before it is dropped, so that the other side reads
/// why it was refused.
///
/// The sending half is ended first, then what arrives is read and thrown away until the other side
/// closes, `wait` has passed or `most` bytes were read. A peer that behaves closes as soon as it
/// has read the refusal, which ends this after one round trip.
///
/// Plain data: start from [`Default`] (1 second, 64 KiB) or [`NONE`](Linger::NONE) and assign the
/// fields. It is [`Describe`] and `#[non_exhaustive]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Describe)]
#[map(deny_unknown_fields)]
#[non_exhaustive]
pub struct Linger {
    /// The time for the whole of it, one deadline and not one for each read; zero for none.
    /// Default 1 second.
    #[map(default = Linger::default().wait)]
    pub wait: Duration,
    /// The bytes read, of the encrypted stream, before giving up; zero for none. Default 64 KiB.
    #[map(default = Linger::default().most)]
    pub most: usize,
}

impl Default for Linger {
    fn default() -> Self {
        Self {
            wait: Duration::from_secs(1),
            most: 64 * 1024,
        }
    }
}

impl Linger {
    /// No lingering: the connection is dropped at once.
    pub const NONE: Linger = Linger {
        wait: Duration::ZERO,
        most: 0,
    };

    pub(crate) fn is_none(&self) -> bool {
        self.wait.is_zero() || self.most == 0
    }

    /// These limits, waiting no longer than until `until`.
    pub(crate) fn capped(mut self, until: Option<Instant>) -> Self {
        if let Some(until) = until {
            self.wait = self
                .wait
                .min(until.saturating_duration_since(Instant::now()));
        }
        self
    }
}

/// Whether the failure is one this side answers with an alert, which the other may not have read
/// yet: TLS's own, and not an alert received. A failure of the transport told it nothing.
pub(crate) fn alerted(error: &PeerError) -> bool {
    let PeerError::Io(error) = error else {
        return false;
    };
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
        .is_some_and(|error| !matches!(error, rustls::Error::AlertReceived(_)))
}

/// Ends the sending half of `stream`, reads on within `limits` and drops it. Errors end it: there
/// is nobody left to tell. A stream that cannot half-close and bound a read is only dropped.
pub(crate) fn drain<S: Read + PeerAddr>(mut stream: S, limits: Linger) {
    if limits.is_none() {
        return;
    }
    let start = Instant::now();
    let mut most = limits.most;
    let mut buffer = [0u8; 4096];
    while most > 0 {
        let left = limits.wait.saturating_sub(start.elapsed());
        if left.is_zero() || stream.half_close(left).is_err() {
            return;
        }
        let room = most.min(buffer.len());
        match stream.read(&mut buffer[..room]) {
            Ok(0) => return,
            Ok(read) => most = most.saturating_sub(read),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return,
        }
    }
}

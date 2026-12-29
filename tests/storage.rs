//! An identity in the application's storage: read, created once and never replaced, one for all who
//! open it together, and in a folder the file it always was.
#![cfg(feature = "generate")]

use std::io;
use std::sync::{Barrier, Mutex};
use std::thread;

use coqui_peer::storage::{Access, Folder, Memory, Storage};
use coqui_peer_tls::{Identity, PeerError};
use zeroize::Zeroizing;

const NAME: &str = "identity.pem";

/// The bodies of the blocks of a file [`Identity::open_or_create`] wrote: a throwaway identity.
const FILE_CERTIFICATE: &str = "MIIBfDCCASKgAwIBAgIUMxJHWrteCsUiwVejXED7CsBT40AwCgYIKoZIzj0EAwIw
FTETMBEGA1UEAwwKY29xdWktcGVlcjAgFw03NTAxMDEwMDAwMDBaGA80MDk2MDEw
MTAwMDAwMFowFTETMBEGA1UEAwwKY29xdWktcGVlcjBZMBMGByqGSM49AgEGCCqG
SM49AwEHA0IABC/KLqCB3o58DND3NUwTK1TS0s+LmysUtC2Zz7EV10fmQGuzdHax
zDoYmt1fkETMleeyPqPlcnoqjRuQmhu0LdajTjBMMB0GA1UdEQQWMBSCEmNvcXVp
LXBlZXIuaW52YWxpZDAdBgNVHQ4EFgQUK5EWRbdxUks5QIPbk3h30QlJFuAwDAYD
VR0TAQH/BAIwADAKBggqhkjOPQQDAgNIADBFAiEAriZFaKL5PlVAEk9LGS4QpTcS
RbhKmC0qDn1N0gsNREsCIG9Sg/IE/eE+WDsVT9Cp77uby06OjlnKYmhBZ+zL34lw";
const FILE_KEY: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgACbjrUoHgs6hH08w
MXsaGptrv718ye4uNqP89A0kP6OhRANCAAQvyi6ggd6OfAzQ9zVMEytU0tLPi5sr
FLQtmc+xFddH5kBrs3R2scw6GJrdX5BEzJXnsj6j5XJ6Ko0bkJobtC3W";
const FILE_ID: &str = "sha256:9e2b41b633c9374851b6472a68c9b04cd17c3b9cc693a2a75528d60b9fb8e91f";

/// The whole file, its armor assembled here so that no source file holds a key block.
fn file() -> String {
    [("CERTIFICATE", FILE_CERTIFICATE), ("PRIVATE KEY", FILE_KEY)]
        .map(|(label, body)| format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----\n"))
        .concat()
}

/// Hands every call on, keeps what access a record was created with, and fails when told to.
#[derive(Default)]
struct Watched {
    records: Memory,
    created: Mutex<Vec<Access>>,
    fail_reads: bool,
    fail_creates: bool,
}

fn locked() -> io::Error {
    io::Error::new(io::ErrorKind::ResourceBusy, "the key store is locked")
}

impl Storage for Watched {
    fn read(&self, name: &str) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
        if self.fail_reads {
            return Err(locked());
        }
        self.records.read(name)
    }
    fn create(&self, name: &str, contents: &[u8], access: Access) -> io::Result<bool> {
        if self.fail_creates {
            return Err(locked());
        }
        self.created.lock().unwrap().push(access);
        self.records.create(name, contents, access)
    }
    fn replace(&self, _: &str, _: &[u8], _: Access) -> io::Result<()> {
        panic!("an identity is never replaced")
    }
    fn take(&self, _: &str) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
        panic!("an identity is never taken")
    }
    fn list(&self, section: &str) -> io::Result<Vec<String>> {
        self.records.list(section)
    }
}

#[test]
fn reading_finds_what_was_created_and_never_makes_one() {
    let storage = Watched::default();
    assert!(Identity::read(&storage, NAME).unwrap().is_none());
    assert!(storage.records.read(NAME).unwrap().is_none());

    let identity = Identity::generate().unwrap();
    assert!(identity.create(&storage, NAME).unwrap());
    let read = Identity::read(&storage, NAME).unwrap().unwrap();
    assert_eq!(read.fingerprint(), identity.fingerprint());
    assert_eq!(*storage.created.lock().unwrap(), [Access::OwnerOnly]);
}

#[test]
fn a_record_that_is_there_is_not_replaced_and_is_not_an_error() {
    let storage: &dyn Storage = &Watched::default();
    let first = Identity::generate().unwrap();
    assert!(first.create(storage, NAME).unwrap());
    let before = storage.read(NAME).unwrap();
    assert!(!Identity::generate().unwrap().create(storage, NAME).unwrap());
    assert_eq!(storage.read(NAME).unwrap(), before);
    let opened = Identity::open_or_create(storage, NAME).unwrap();
    assert_eq!(opened.fingerprint(), first.fingerprint());
}

#[test]
fn opening_makes_an_identity_once_for_its_owner_alone() {
    let storage = Watched::default();
    let made = Identity::open_or_create(&storage, "keys/identity.pem").unwrap();
    let again = Identity::open_or_create(&storage, "keys/identity.pem").unwrap();
    assert_eq!(again.fingerprint(), made.fingerprint());
    assert_eq!(*storage.created.lock().unwrap(), [Access::OwnerOnly]);
}

#[test]
fn concurrent_callers_open_one_identity() {
    const CALLERS: usize = 8;
    let directory = tempfile::tempdir().unwrap();
    let storages: [&dyn Storage; 2] = [&Memory::default(), &Folder::at(directory.path())];
    for storage in storages {
        let together = Barrier::new(CALLERS);
        let ids: Vec<_> = thread::scope(|scope| {
            let callers: Vec<_> = (0..CALLERS)
                .map(|_| {
                    scope.spawn(|| {
                        together.wait();
                        Identity::open_or_create(storage, NAME)
                            .unwrap()
                            .fingerprint()
                    })
                })
                .collect();
            callers
                .into_iter()
                .map(|caller| caller.join().unwrap())
                .collect()
        });
        let kept = Identity::read(storage, NAME)
            .unwrap()
            .unwrap()
            .fingerprint();
        assert_eq!(ids, [kept; CALLERS]);
    }
}

#[test]
fn a_storages_error_reaches_the_caller_unchanged() {
    let reads = Watched {
        fail_reads: true,
        ..Watched::default()
    };
    let creates = Watched {
        fail_creates: true,
        ..Watched::default()
    };
    let identity = Identity::generate().unwrap();
    for error in [
        Identity::read(&reads, NAME).unwrap_err(),
        Identity::open_or_create(&reads, NAME).unwrap_err(),
        Identity::open_or_create(&creates, NAME).unwrap_err(),
        identity.create(&creates, NAME).unwrap_err(),
    ] {
        let PeerError::Io(error) = error else {
            panic!("not the storage's error: {error:?}")
        };
        assert_eq!(error.kind(), io::ErrorKind::ResourceBusy);
        assert_eq!(error.to_string(), "the key store is locked");
    }
}

#[test]
fn a_record_that_is_no_identity_is_refused_and_left_as_it_is() {
    for record in [&b""[..], b"not an identity", b"\xff\xfe"] {
        let storage = Memory::default();
        assert!(storage.create(NAME, record, Access::OwnerOnly).unwrap());
        assert!(matches!(
            Identity::read(&storage, NAME),
            Err(PeerError::Certificate)
        ));
        assert!(matches!(
            Identity::open_or_create(&storage, NAME),
            Err(PeerError::Certificate)
        ));
        assert_eq!(storage.read(NAME).unwrap().unwrap()[..], *record);
    }
}

#[test]
fn a_folder_keeps_the_file_byte_for_byte() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join(NAME);
    std::fs::write(&path, file()).unwrap();
    let (folder, name) = Folder::of_file(&path).unwrap();
    let read = Identity::read(&folder, &name).unwrap().unwrap();
    assert_eq!(read.fingerprint().to_string(), FILE_ID);
    let opened = Identity::open_or_create(&folder, &name).unwrap();
    assert_eq!(opened.fingerprint().to_string(), FILE_ID);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), file());

    let copy = directory.path().join("nested").join(NAME);
    assert!(opened.create(&folder, "nested/identity.pem").unwrap());
    assert_eq!(std::fs::read_to_string(&copy).unwrap(), file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&copy).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

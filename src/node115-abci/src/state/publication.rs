//! Snapshot publication at node #115 state.rs:201, live 0x22ed1f0 and
//! replay 0x5485a60 / 0x5485f80. The writer's two owned results are opaque.
use std::fmt::Debug;

/// Host operations outside the publisher. The two paths from `periodic`
/// are the periodic file and the directory passed to `prepare`.
pub trait SnapshotPublisher {
    type Filename: AsRef<str>;
    type First;
    type Second;
    type Error: Debug;

    fn height(&self) -> u64;
    fn periodic(&self, height: u64) -> (Self::Filename, String);
    fn path(&self, parts: &[&str; 1]) -> Self::Filename;
    // The writer and report borrow the original filename headers. The report also
    // takes the addresses of the input slice and height (live +0x269..+0x2df).
    fn write(&self, periodic: &Self::Filename) -> (Self::First, Self::Second);
    fn prepare(&self, directory: &str) -> Result<(), Self::Error>;
    fn link(&self, periodic: &str, destination: &str) -> Result<(), Self::Error>;
    fn linked(
        &self,
        description: &&str,
        periodic: &Self::Filename,
        destination: &Self::Filename,
        height: &u64,
    );
}

/// Keep the writer's results alive through the linked-state report.
/// Preparation failure unwinds. The link result is dropped before reporting.
#[inline(always)]
pub fn publish_snapshot<S: SnapshotPublisher>(
    store: &S,
    description: &str,
) -> (S::First, S::Second) {
    let height = store.height();
    let (periodic, directory) = store.periodic(height);
    let destination = store.path(&["abci_state"]);
    let (first, second) = store.write(&periodic);
    store.prepare(&directory).unwrap();
    let _ = store.link(periodic.as_ref(), destination.as_ref());
    store.linked(&description, &periodic, &destination, &height);
    (first, second)
}

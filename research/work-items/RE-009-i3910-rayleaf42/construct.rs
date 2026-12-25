// MIT. Out-of-line buffer constructor with the repository's SnapshotRoot type.
#[path = "../../../src/node115-db/src/snapshot_root.rs"]
mod snapshot_root;
include!("../RE-009-i3910-arguments-proof/allocator.rs");
pub type Root = snapshot_root::SnapshotRoot<blake3::Hasher>;

#[inline(never)]
pub fn fresh() -> Root {
    Root::Leaf(Box::write(
        Box::new_uninit(),
        std::io::BufWriter::with_capacity(32 * 1024, blake3::Hasher::new()),
    ))
}

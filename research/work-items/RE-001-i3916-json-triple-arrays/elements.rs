// Layout carrier for the 32-byte per-kind map whose encoder 0x2d17ac0 is called by the
// second three-element writer. Only its size and the out-of-line call matter here.
#[derive(Clone, Default, Serialize)]
pub struct KindMap {
    pub pxs: BTreeMap<u64, u64>,
    pub n: u64,
}
const _: () = assert!(std::mem::size_of::<KindMap>() == 32);

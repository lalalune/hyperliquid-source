pub struct L4Snapshots;
impl L4Snapshots {
    #[inline(never)]
    pub fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("struct variant FileSnapshotRequest::L4Snapshots")
    }
}
fn main() {
    std::hint::black_box(L4Snapshots::expecting as *const ());
}

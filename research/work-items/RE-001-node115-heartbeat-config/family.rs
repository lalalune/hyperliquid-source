type SignatureLayout = [u64; 9];
#[derive(Deserialize)]
pub struct ColdQuorumL1Hash {
    pub l1_hash: [u8; 32],
    pub a: Vec<SignatureLayout>,
    pub b: Vec<SignatureLayout>,
}
#[derive(Deserialize)]
pub struct SignedIndexedUpload {
    pub hvs: [Vec<u8>; 3],
    pub a: Vec<SignatureLayout>,
    pub b: Vec<SignatureLayout>,
}
#[derive(Deserialize)]
pub struct VisorTimeLock {
    pub seen_time: [u32; 3],
    pub binary_hash: [u8; 32],
    pub socially_verified: bool,
    #[serde(default)]
    pub quorum_verified: bool,
}
fn readers() {
    black_box(base::u::read_from_file::<bool> as fn(&str) -> _);
    black_box(base::u::read_from_file::<String> as fn(&str) -> _);
    black_box(base::u::read_from_file::<Option<ColdQuorumL1Hash>> as fn(&str) -> _);
    black_box(base::u::read_from_file::<SignedIndexedUpload> as fn(&str) -> _);
    black_box(base::u::read_from_file::<VisorTimeLock> as fn(&str) -> _);
}

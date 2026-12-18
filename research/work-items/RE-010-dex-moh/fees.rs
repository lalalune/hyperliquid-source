pub struct DeployerFees { x: Buckets<u64, DeployerFeeState>, y: [u64; 3], n: u64, z: [u64; 2] }
impl Serialize for DeployerFees {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(&self.x)
    }
}

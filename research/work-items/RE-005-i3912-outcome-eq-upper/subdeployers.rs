
#[derive(Clone, Eq, PartialOrd, Ord)]
pub struct SubDeployers(Vec<SetSubDeployerInput>);

impl PartialEq for SubDeployers {
    #[inline(always)]
    fn eq(&self, other: &Self) -> bool {
        if self.0.len() != other.0.len() {
            return false;
        }
        let mut i = 0;
        while i < self.0.len() {
            if self.0[i] != other.0[i] {
                return false;
            }
            i += 1;
        }
        true
    }
}

mod validators {
    use super::*;

    #[inline(never)]
    pub fn members(validators: &Validators, round: u64) -> Result<BTreeSet<Address>, Error> {
        let stakes = validators.stakes(round)?;
        Ok(map::keys(stakes).cloned().collect())
    }
}
use validators::members;

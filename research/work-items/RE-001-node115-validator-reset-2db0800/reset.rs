
#[inline(never)]
pub fn reset_votes(map: &mut L1Map<ValidatorL1VoteAction, Vote>) {
    *map = L1Map::default();
}

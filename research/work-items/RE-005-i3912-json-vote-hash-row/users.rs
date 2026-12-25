
type VoteRow = (crate::types::Hash, bool);
#[inline(never)]
pub fn append_vote(rows: &mut Vec<VoteRow>, row: VoteRow) {
    rows.push(row)
}
#[inline(never)]
pub fn vote_pairs(rows: &[VoteRow]) -> usize {
    rows.windows(2).filter(|pair| pair[0].1 != pair[1].1).count()
}

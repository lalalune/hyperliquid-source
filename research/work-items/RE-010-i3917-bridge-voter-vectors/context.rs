pub fn digests(x: &[Digest]) -> std::collections::BTreeSet<Digest> {
    x.iter().copied().collect()
}

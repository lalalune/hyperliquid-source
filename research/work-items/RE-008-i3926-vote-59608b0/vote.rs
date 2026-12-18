#[cold]
fn lookup_round(qc: &Qc) -> &u64 {
    if qc.word38.saturating_add(1) == qc.word30 {
        &qc.word38
    } else {
        &qc.word40
    }
}

#[inline(never)]
fn make_vote(address: &Address, block: &Block) -> Vote {
    use digest::HighQc;
    use rounds::Rounds;
    let qc = block.parent.high_qc();
    let round = block.round();
    let parent = qc.word30;
    let grandparent = *lookup_round(qc);
    let hardfork = Hardfork { version: qc.word20, round: qc.word28 };
    Vote {
        address: *address, round, parent, grandparent, hardfork,
        digest: digest::digest(&Payload::Block(block)),
    }
}

**Checked for each window.** The FDE extent and every byte outside relocation fields. The relocation fields (allocator, memcpy and handle_error imports, the reserve helper and BTreeMap Iter::next calls) are masked, not linked.

**Observed.** Both bodies are the same code: a Vec from_iter over a Chain of two L1Map row iterators (0x48 bytes each, copied with one 0x90-byte memcpy; tag 3 marks an exhausted half, tag 2 the VecDeque form). Rows are 48 bytes. Each element is 8 bytes: the address of the row key (the row start for the VecDeque form, the key reference returned by Iter::next for the BTreeMap form). Callers: 0x2c47660 for 0x22b2a70; 0x55aca20 and 0x55b2720 for 0x5aca580. The RE-001 owner table puts both functions and 0x2c47660 in assets.

**Inferred.** The source is a.iter().map(|(k, _)| k).chain(b.iter().map(|(k, _)| k)).collect::<Vec<&K>>() with an 8-byte K and a 40-byte value. Chaining first and mapping once (ck_a in the crate) gives a 1449-byte body that does not match. K is modelled as u64 and the value as V40; neither is recovered.

**Build devices.** All other functions in keys.rs are company that keeps the BTreeMap Iter::next and the reserve helper out of line. Removing the kw_* and kv_* groups loses the match. codegen-units is 4 in Cargo.toml (5 also matches); other counts do not, and those trials are not logged in this packet.

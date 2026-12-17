# RE-007 #3916 · position account indexes after fill-side selection

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base ada01a7998f7d37a75afc1b06bcb7a4d156f4fbf plus this packet and the
lib.rs and tests/account_indexes.rs changes in src/node115-position-transition.
Boat reported missing Git ancestry during sync. The crate and its sole path
dependency node115-quantity-notification had no diff against origin/main
b7afab26968638c5f50e58fd5f8796fe725a398a. No catalogue windows started at
0x4205f50, 0x4487910 or 0x448b9d0 there. Local seed items were empty.

## Question and observations

The RE-006-node115-position-transition-caller model ends at quantity entry.
The merge, book, collection, physical, ring, ring_merge and tree units
handle row arithmetic or storage. Which account memberships surround the
resolved collection call? See offline.log for VA, bytes and operands.
All addresses are ELF VAs. The verifier reads actual .eh_frame FDEs using
the record locations from work/index/node-115-fde.tsv, checks complete
linear decoding and checks direct jump destinations in the caller.

* 0x2419fde calls through 0x64e5b50 with RELATIVE addend 0x4487910.
  The caller saves 16+4 bytes from selected +0xf8 before the tag guard.
  The normal tag-1 path saves the pointer returned by 0x4717ed0 at
  stack +0xb0 and its +0x20 qword at stack +0xa8.
* Before 0x4487c1e calls 0x4203320 with that pointer, the tree at
  state +0x128 is searched using 20-byte memcmp. Equality at 0x4487b4b
  skips the insertion call at 0x4487be1. Null root and leaf miss converge
  at 0x4487b8a. Both insertion sites use 0x3708fc0, which increments
  the tree word at +0x10 at 0x3709089.
* 0x4487c23 reloads collection +0x20. Saved nonzero and new zero
  calls 0x3903190 with state +0x110 and the saved account. This helper
  compares 20 bytes, exits on leaf miss, and on equality calls 0x35bac20
  then decrements tree +0x10. Saved zero and new nonzero searches
  state +0x110, exits on equality at 0x4487d05 and calls 0x3708fc0 on
  absence at 0x4487d8a. The leaf miss uses the backward edge at 0x4487da6.
  Both unchanged zero classifications return without checking membership.

## Interpretation and limits

SelectedSide::with_account_indexes models these writes as two logical
BTreeSets. The names touched and nonempty are local interpretations.
Only the zero classification of the collection word matters here. It is
distinct from signed row size, price, wei and the quantity notification
counter. The caller supplies the pre-call word and a closure returning
the post-call word and payload. Assume stable side bytes, valid trees,
successful lookup and normally returning helpers. Err stops at the
collection boundary with the first set already updated. This is a model
cut, with no claim about native unwind or rollback. Initial inconsistent
memberships deliberately distinguish no-op from reconciliation.

The comparison follows the three decoded conditional branches using
synthetic qwords and summarizes the set helpers by their observed search
and length changes. It does not emulate the tree, recover other writers,
implement allocation or prove reachable fills. No captured execution,
compiler identity, registered bytes, full integration or gate change.
0x4487910 is a semantic candidate only. No new byte window is proposed.

## Replay from repository root

```sh
make doctor
make verify
p=research/work-items/RE-007-node115-part-risk-21-proof
cargo +1.95.0 test -j2 --offline --locked --manifest-path src/node115-position-transition/Cargo.toml
python3 "$p/verify.py" > work/r21-replay.log
diff -u "$p/offline.log" work/r21-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Baseline doctor and verify exited 0 (analysis ready, exact rebuild unavailable,
39 imports and 9658 manifests). Rust 1.95.0, GNU objdump 2.42, Capstone
5.0.7 and pyelftools 0.32. See tests.log for 41 passing tests including
two new ones. First verifier run misparsed the test name as a matrix row.
Splitting on the last marker fixed extraction. All 18 rows agree, including
u64::MAX. After digest validation the verifier flips JNE to JE in a private
copy at 0x4487c35 and requires six disagreements. No normalization masks.

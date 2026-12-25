# RE-001 · rust-core part 6: drop of the margin-table JSON pair result (0x3f2eef0)

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only;
addresses are ELF virtual addresses, ends exclusive. Issue 11390.

## Result

One complete #115 FDE, [0x3f2eef0, 0x3f2f036), 326 bytes, is relocation-qualified against the rustc 1.95.0 post-ThinLTO
function `core::ptr::drop_in_place::<Result<(MarginTableId, MarginTable), serde_json::Error>>` built by `build.sh`:
300 bytes raw-equal, every byte outside its 7 relocation fields equal, and every operand reaches a consistent #115
target (`census.py`, `offline.log`). Registered in `research/byte-windows/rust-core-p06-margin-pair-result-drop.json`
as foundation / rust-core (compiler drop glue).

## Observations (from #115)

* The only callers are two cleanup sites (0x3f790cd, 0x3f790dc) of the JSON tuple seed 0x3f78ce0
  (`next_element_seed` for `(MarginTableId, MarginTable)`, compiled in RE-001-node115-foundation-json-margin-pair,
  whose README records that the cleanup argument is 8 bytes into the tuple and whose rebuild.py lists 0x3f2eef0 as a
  miss, 200 against 326 bytes).
* Err arm (niche i64::MIN in the String capacity at +8): frees the boxed 0x28-byte `serde_json` ErrorImpl after dropping
  its code: tag 0 frees a `Box<str>`, tag 1 calls the out-of-line `drop_in_place::<io::Error>` 0x3f38b20.
* Ok arm: frees the description String at +8; the L1Map at +0x20 either frees a VecDeque buffer of 40-byte
  `(u64, MarginTier)` rows or drains the BTreeMap through `IntoIter::dying_next` (0x39077c0).

## Source and limits

* `MarginTable`, `L1Map` and `MarginTier` are the types of `src/node115-risk-margin-table-serde` (path dependency).
  `MarginTableId(NonZeroU32)` is a stand-in with the layout used by the state JSON reader harnesses. The window is
  registered as compiler drop glue (foundation / rust-core), not as first-party credit.
* `harness/src/main.rs` holds company functions only (a JSON parse of the pair, two never-inlined `io::Error` users and
  a never-inlined `BTreeMap<u64, MarginTier>` collect). They set the inlining context: with them the serde_json error
  drop is inlined and the `io::Error` drop stays out of line, as in #115. They are build devices, not claims about the node.
* Scratch probes (not committed, so their numbers are not evidence here) dropped the bare `MarginTable` (String at +0,
  a different layout) and gave an out-of-line `serde_json::Error` drop before the company functions were added.

## Reproduce

    research/work-items/RE-001-node115-rust-core-p06-margin-pair-result-drop/build.sh $TMPDIR/mtb
    python3 research/work-items/RE-001-node115-rust-core-p06-margin-pair-result-drop/census.py --verify --rebuild $TMPDIR/mtb/release/deps

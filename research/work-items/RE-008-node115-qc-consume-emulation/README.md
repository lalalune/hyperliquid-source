# RE-008: #115 QC consumption at `0x2e08750` and the certified-hash check at `0x2e1fe30`, emulated over exact vectors

- Component ID: `consensus` (acceptance issue #3926), task RE-008.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base commit: `c058730db1b19288c579f2e53e536d773aefa04c`.
- Claim status: observations from interpreting the target bytes with stubbed callees;
  names and the fmt-template decoding rule are inferences; callee behavior is unresolved.
- Scope: the QC consumer `0x2e08750..0x2e089f4`, the round/hash check
  `0x2e1fe30..0x2e20047` and the ring search `0x24c5f50..0x24c606c` (executed, not stubbed),
  validated against `node115-consensus` `HotStuffVoteState::process_certificate` and
  `record_qc_and_check_equivocation`. Excluded: the bodies of `0x2e19920`, `0x2cacdb0`,
  `0x150b310`, `0x635de30` and `0x2448aa0`, QC decode, signature and stake checks.

This validates the recent highest-QC landing (`0dff1bb71`, `highest-qc-retention`), whose
evidence was static only, and the parent packets `RE-008-node115-hotstuff-vote-and-qc` and
`RE-001-node115-mempool-conflict`.

## Reproduce

Python 3.12.3, Capstone 5.0.7 (decoder in `tools/x86_115.py`), cargo/rustc 1.95.0.

```sh
p=research/work-items/RE-008-node115-qc-consume-emulation
python3 $p/verify.py            # re-derives every TSV and fails on any difference
python3 $p/rust_controls.py     # Rust corruption controls (restores voting.rs)
cargo +1.95.0 test --offline --locked --manifest-path src/node115-consensus/Cargo.toml --test qc_consume_vectors
python3 -m unittest tests/test_node115_qc_consume_emulation.py
(cd $p && sha256sum -c MANIFEST.sha256)
```

`verify.py --write` regenerates `facts.tsv`, `record.tsv`, `process.tsv` and `controls.tsv`.
The binary is only read. The interpreter executes the three bodies above; every other call
goes to a recording stub. The full run takes about 1.5 s.

## Evidence

`facts.tsv` binds the three FDE extents and body digests (the `0x2e08750` and `0x2e1fe30`
digests equal those in `RE-008-node115-hotstuff-vote-and-qc/records.json`), the four
`R_X86_64_RELATIVE` slots, both `mempool.rs` Locations and the diagnostic template.

Observations from `process.tsv` (15 vectors) for `0x2e08750(state, qc)`:

1. It first calls `0x2e1fe30(state+0xb8, qc+0x30, stack copy of qc+0x48..+0x68)`.
2. The 0x68-byte record replaces `state+0x720` only if `qc+0x30 > state+0x750` unsigned.
   Equal rounds (P02, P12 at `u64::MAX`, P15 at 0) and `1` against `2^63` (P10) keep the
   old record. Over a 0x1000-byte state window, only bytes in `+0x720..+0x788` change.
3. Replacement first releases the old collection: a ring frees `(ptr, cap*0x60, 0)`
   through slot `0x64df4a0` (none for capacity 0); a tree (`+0x720 == 0x8000000000000000`)
   is drained from root/height/length at `+0x728/+0x730/+0x738` by `0x2448aa0`.
   Without replacement the incoming collection is released the same way, after the advance.
4. Both branches call `0x2e19920(state, qc+0x30, &0x8000000000000001)` exactly once
   (absent TC). The return AL is that call's AL.
5. A conflicting stored hash is logged but blocks neither replacement nor advance (P13).

Observations from `record.tsv` (35 vectors) for `0x2e1fe30(obj, round, hash_ptr)`:

6. `obj+0xc0 == 0x8000000000000000` selects an inline B-tree search: values at
   `node+0x20*i`, keys at `node+0x168+8*i`, `len` u16 at `+0x1c2`, edges at `+0x1c8+8*i`,
   root `obj+0xc8`, height `obj+0xd0`. Otherwise a ring of 40-byte rows (capacity `+0xc0`,
   buffer `+0xc8`, head `+0xd0`, length `+0xd8`; key at row `+0`, hash at `+8`) is searched by
   `0x24c5f50`, including wrapped rings with the key in either slice (R10..R13, R28..R35).
7. Ring and tree forms give the same outcome for the same logical rows: 10 equal (no
   call), 10 conflict and 15 miss vectors. A difference in any tested byte (0, 1, 7, 15, 16,
   17, 24, 30, 31) is a conflict. Keys compare unsigned (`2^63`, `u64::MAX`).
8. A miss makes one call `0x2cacdb0(obj+0xa0 = state+0x158, round, hash_ptr,
   mempool.rs:826:44)`. That is the FIFO upsert of `RE-001-node115-mempool-fifo-replacement`.
9. A conflict makes one call through slot `0x64e0b18` (`0x150b310`, the shared diagnostic
   emitter) with outer template `{}` (`0x43b857`) and Location `mempool.rs:818:17`. Its one
   argument is a `fmt::Arguments` whose template at `0x449e8c` reads
   `{}: Bad certified hashes for round={}: {} != {}`. The arguments are the 19-byte `&str`
   `CONFIGURATION ERROR` (`0x6451c48` -> `0x61729b`), the round, the caller's incoming hash
   and a stack copy of the stored hash. Formatters are `0x24a7c50`, slot `0x64e87e0`
   (`0x457cee0`) and slot `0x64e87e8` (`0x5bb78f0`) twice. Neither the upsert nor any write
   to the collection follows.

The template rule is inferred from the bytes: `0xc0` is an argument, a byte below `0x80`
is a literal length, and `0x00` ends the template. The lengths fit exactly (33, 2 and 4 bytes).

`controls.tsv`: ten single-instruction mutations of the target bytes (`jbe`, the
`+0x750` displacement, the TC-tag `inc`, the advance argument, `jno`, the 32-byte `je`,
the `pcmpeqb` operand, the tree equality exit, the ring search `cmova` and the found-index
bound) each change 3 to 39 vector outcomes. The original bytes are checked first.

## Implementation and comparison

`src/node115-consensus/tests/qc_consume_vectors.rs` parses the retained TSV files and
replays all 50 vectors. For each vector it checks `updated_highest_qc`, the retained
certificate, the alert round and both hashes, the certified map after the call, one advance
with the QC round and no TC (`rounds.round == qc_round + 1` from round 0), and agreement
between the alert and the native log call. Result: 2 passed. `rust_controls.py` rewrites
one `voting.rs` statement at a time. Each of its three corruptions fails the test (see
`rust-controls.log`): replacing on equal rounds, comparing 16 hash bytes and storing a
conflicting hash. No compiled-code comparison or byte-window registration is claimed.

## Results and limitations

- 50/50 emulated vectors agree with the model, and 10/10 target mutations plus 3/3 model
  mutations are detected.
- The model diverges where these vectors do not reach. On a miss, native calls the FIFO
  upsert, which evicts the oldest inserted rounds once the queue length at `state+0x170`
  exceeds the limit at `state+0x198`. `HotStuffVoteState::certified_blocks` is unbounded.
  The limit's writer is not located. Follow-up: `RE-008-node115-certified-fifo-emulation`
  finds it (100,000, stored by the constructor `0x2e1b6b0`), runs the upsert and bounds the model.
- Stubs stand in for `0x2e19920`, `0x2cacdb0`, `0x150b310`, `0x635de30` and `0x2448aa0`.
  The last is a contract stand-in that yields `length` items. None of these behaviors is
  validated here. QC decoding, signature recovery and stake thresholds are upstream of
  this packet.
- No progress gate is requested. All #3926 gates remain false.

Next question: run `0x2cacdb0` with its map helpers (`0x2db9a40`, `0x24bd820`, `0x2dcb4b0`)
under the interpreter, find the writer of `state+0x198`, and bound the model's certified map.

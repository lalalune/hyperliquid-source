# RE-010 #3914: target-run nonce ring vectors and caller census for `l1-shared`

- Component ID: `l1-shared` (issue #3914, nonce and replay state).
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: base `ccea7b919`. No reference source is used.
- Claim status: the vectors, extents, references and byte patterns below are observations. That the
  Rust model agrees on these inputs is a measured result, not proof for every input.
- Scope included: the admission check `0x4228080..0x4228309`, the wrapper `0x4228310..0x4228578`
  and the callees they reach. All references to the check, the wrapper and the wrapper's
  function-pointer slot. The Rust model `l1_shared::nonce_set` (`NonceRing::check`, `NonceRing::admit`,
  `clock_to_unix_millis`, `EXPANDED_WINDOW_ADDRESSES`).
- Scope excluded: the account lookup `0x3be7e80` and the five callers' bodies. Covered elsewhere:
  `action-wire-nonce-admission-115` (Python model) and `RE-005-node115-action-signing/expiry.py`
  (expiry tail). Also excluded: the nonce-set deserializer (`RE-004-node115-nonce-key-decode`) and
  native error objects.

## Question

The l1-shared Rust ring was checked against hand-written cases only. The earlier packet compared its
own Python model with the machine code. Does the Rust model reproduce the #115 bytes when ring state
persists across calls? And which callers can reach the pending-container and second-flag arms of the check?

## Reproduce

From the repository root. Python 3.12 with numpy and capstone 5 (census only), Rust 1.95.0 from
`rust-toolchain.toml`. Offline. The binary is never executed.

```sh
python3 research/work-items/RE-010-node115-nonce-ring-persistent-vectors/verify.py --rust
CARGO_TARGET_DIR=work/target/l1-shared cargo test --offline --locked --manifest-path src/l1-shared/Cargo.toml
cd src/l1-shared && cargo clippy --offline --locked --all-targets -- -D warnings
```

`verify.py` checks the digest and that the ten functions start FDEs. It then runs the original bytes in
the offline interpreter of `tools/action_wire_nonce_admission_115.py`. It rederives `check.tsv`,
`sequences.tsv` and `addresses.tsv` (seed 3914), requires byte equality with the committed files,
and recomputes `verification.json`. `--write` regenerates the files. `--rust` also runs the Rust test
and the corrupted-vector controls. A run takes about one minute.

What runs from target bytes: the check `0x4228080`, wrapper `0x4228310`, special-address tests
`0x421a520` and `0x421a3c0`, ring search `0x4551530`, evict fold `0x450c430`, 24-byte ring search
`0x4555f40`, B-tree search `0x35bd8a0`, `VecDeque` insert `0x454b8c0` and grow fix-up `0x4560af0`.
There are two contracts: `memmove`/`memcpy` (an overlap-safe copy) and the RawVec grow step behind
slot `0x64ea7b8` (capacity `max(2*cap, 4)`, buffer kept in place).

## Evidence

| File | Content |
| --- | --- |
| `check.tsv` | 2,000 single calls of `0x4228080`. Columns: clock inputs, flags, ring generator, layout, nonce, pending container and the raw 24-byte record |
| `sequences.tsv` | 20 sequences, 2,710 wrapper calls and 12 restarts on persistent ring memory. Each call records the raw record words and the logical ring after it (length, ends, FNV-1a-64) |
| `addresses.tsv` | the 19 window addresses read from instruction operands, 4 ordinary addresses and 76 one-bit near misses (bytes 0, 15, 16 and 19) |
| `verification.json` | counts, the reference census, and the patch, census and Rust controls |

Each ring holds `base + i*step + (i*7919 mod step)`. This is strictly ascending, so the Rust test
rebuilds it exactly. Each output word is prefilled with `5eed5eed5eed5eed` before every call, so the
vectors show which words the target writes.

Observations from the target runs:

1. **Check record.** A success writes `(0x1a2, 1, insertion index)`. `0xcb`, `0xcc` and the floor or bound
   rejections write both words. Duplicate `0xcd` writes only word 1, and pending `0x61` writes neither.
   The 2,000 rows comprise `0x1a2` 1,108, `0xcb` 373, `0xcc` 196, `0xcd` 246 and `0x61` 77. The `0x61`
   rows use 24-byte-ring and B-tree containers.
2. **Wrapper record.** A success stores only the tag at `0x42284a4`, leaving both words unwritten. A
   failure copies the check's record, and its undefined words carry stack residue. The 2,710 calls are
   `0x1a2` 2,000, `0xcb` 333, `0xcc` 141 and `0xcd` 236.
3. **Persistent state.** The outcome depends only on the logical ring. In 12 restarts the memory was laid
   out again with a new capacity and head, and both sides continued to agree. Sequence 7 starts with 405
   entries. A success with a window-400 signer trims to 400. A later success with a near-miss (window-100)
   signer trims the same ring from 401 to 100 in one call. A window-400 success then grows it again
   without trimming. Altogether 1,141 successes trimmed the ring.
4. **Clock.** All rows agree across years -900..3000 and the edge years 0, ±1, ±400, 401, -399, 1600,
   1900, 1969, 1970, 2000, 2100, 2400, 262143 and -262144. The test also used random chrono flag
   nibbles and leap-second nanoseconds (`>= 1e9`). The exact bound words of `0xcc`/`0xcb` rows pin the
   computed millisecond clock, including its clamp at 0.
5. **Callers (census of all `.text` bytes and `.rela.dyn`).** The check has one reference, `call 0x4228080`
   at `0x422840a` in the wrapper. The wrapper has no code reference and one RELATIVE relocation, slot
   `0x64e7ef0`. The slot is read only by five `call qword ptr [rip+...]` sites: `0x2c7674c`
   (FDE `0x2c766e0`), `0x5484be0` (`0x54848e0`), `0x54854a0` (`0x54851a0`), `0x560dc1c` (`0x560dbb0`)
   and `0x560dd0c` (`0x560dca0`). **Each executes `xor r9d, r9d` (`45 31 c9`) just before the call**, so
   the pending-container argument is always null. The wrapper also always stores the second flag as 0
   (`0x42283f3 movb $0x0, 0x2d(%rsp)`).

Inference from observation 5 (within this PIE, where data code pointers need a relocation): in #115,
the check's evict-fold arm (tag `0x61`, "Too many pending nonces") and its second-flag bounds
(`+86,280,000`/`-172,680,000` ms) cannot be reached through any referenced path. On reachable paths the
replay gate is the 100/400 ring floor, the +24 h/-48 h block-clock window and exact-duplicate rejection.
Successes insert and trim the persistent ring.

## Implementation and comparison

`src/l1-shared/tests/nonce_ring_target_vectors.rs` (MIT, independent) runs three tests. It reads the
packet files at run time; `L1_SHARED_NONCE_VECTORS` overrides the directory.

- `check_vectors_match_target_0x4228080`: all 2,000 rows agree with `NonceRing::check` and
  `clock_to_unix_millis`. Words the model leaves undefined must equal the unwritten marker. Six altered
  models are each refuted by target rows: window flag flipped (616 rows), second flag flipped (374),
  clock +1 ms (327), clock -1 ms (304), pending container dropped (77) and nanoseconds ignored (221).
- `persistent_sequences_match_target_0x4228310`: `NonceRing::admit` matches the tag and the defined
  words after all 2,710 calls. It also matches the whole logical ring: length, ends and FNV-1a-64 of every
  entry. A restart reloads the ring through `from_deserialized`.
- `expanded_window_table_equals_the_target_constants`: the 19 target constants equal
  `EXPANDED_WINDOW_ADDRESSES` as a set. Every ordinary and near-miss address gets the 100 window.

No Rust source changed: the model already agreed. Debug test, clippy `-D warnings` and rustfmt of the
new file pass. The full crate test passes 16 tests.

Controls (all in `verification.json`):

- 11 one-byte target patches, each re-run over both vector files and each detected. They change the
  window, the bound immediates, the wrapper's trim constants and flag store, the set-hit flag and the
  third inline compare. Rows changed per patch: check 198/125/90/106/52/47/0/0/0/0/0 and sequences
  269/25/2170/0/805/0/1599/339/2737/607/2330. The second-flag immediates change only check rows, as
  observation 5 predicts.
- 2 census controls: a non-null pending argument at `0x5484bdd`, and the wrapper's call retargeted to
  itself. Each modified ELF copy is rejected.
- 6 corrupted-vector controls each make the Rust test fail (exit 101). They cover a check insertion
  index, a rejection tag, an upper-bound word, a sequence ring digest, a sequence tag and a ring length.

## Results and limitations

- 4,710 target-run cases (2,000 check, 2,710 persistent wrapper) agree with the Rust model, with 0
  mismatches. This counts selected inputs, not a proof over the input space or a byte-identity result.
- The memmove and RawVec grow steps are contracts. Capacity growth is not part of the Rust model.
- Caller bodies, the account lookup and the native error objects are excluded. So is how admission
  persists through the AgentTracker serializer and deserializer.
- No component gate is requested. `mapped`, `built`, `behavior` and `identity` stay false.

Next question: show that the five slot callers' ring keys (`+0x3af0`/`+0x4660` maps) and the
AgentTracker `address_to_nonce_set` decoder (`RE-004-node115-nonce-key-decode`) refer to the same
persisted map. A restart would then replay the decoded `address_to_nonce_set` into `NonceRing` state.

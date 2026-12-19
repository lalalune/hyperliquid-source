# RE-001 #3914: sweep selection callback 0x24e5f90 executed on #115 bytes, with a Rust model

- Component ID: l1-shared (issue #3914 "Agent owner selection `0x2a8ccc0` (1,653 B) and callback `0x24e5f90`
  (543 B)"). Follows `RE-001-i3914-l1-shared-ownership-sweep-selection`, which derived the keep predicate from the
  callback's CFG with abstract helper outcomes (no execution, no Rust).
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: origin/main `a0cbc8f894` plus this lane's spot-sum and tag4-vault-equity commits.
- Claim status: observation for the executed results, call order and Vec header; the reading of the rows as
  rayon producer items and of the output as a rayon fold Vec is inference. No gate change, no window registered.
- Scope included: every instruction of the FDE `[0x24e5f90, 0x24e61af)` (543 B, 144 instructions) before the
  landing pad `0x24e6179`. Excluded: the dispatcher `0x2c32960` (hook; executed in the dispatch-tags, spot-sum and
  tag4-vault-equity packets), the `0x4716880` lookup and the Vec grow `0x43bc600` (hooks), the unwind pad, the
  caller `0x29f97e0` and the set construction `0x2a8ccc0`.

## Reproduce

Python 3.12.3, Capstone 5.0.7, rustc/cargo 1.95.0, from the repository root:

```sh
python3 -B research/work-items/RE-001-i3914-l1-shared-sweep-selection-exec/verify.py   # compare with offline.log
(cd src/l1-shared && cargo +1.95.0 test --offline --locked --test sweep_selection_115)
bash research/work-items/RE-001-i3914-l1-shared-sweep-selection-exec/rust_mutants.sh
(cd research/work-items/RE-001-i3914-l1-shared-sweep-selection-exec && sha256sum -c MANIFEST.sha256)
```

verify.py reads the ELF only (about 2 s). It checks the FDE and body digest, that the only `call rel32` caller is
`0x29f988e` in `0x29f97e0` and no RELATIVE slot names the callback, the grow slot `0x64e4d30 -> 0x43bc600`, then
interprets the body over 498 vectors, compares each with an independent Python model, runs 7 one-byte mutation
controls and checks that records.json and the vector file have not drifted (`--write` regenerates them).

## Evidence

Entry: RDI = out (four words), RSI = folder `(cap, ptr, len, env)`, RDX = `&(begin, end)` of 0x60-byte rows.
`env` points to a closure `C`; `C[0]` is the address of the old counter, `C[1]` the exchange. For each row (stride
`0x60`, key at `+0x48`): the bucket is the little-endian u64 at row `+0x54` (the key's last eight bytes) modulo 40
(reciprocal `0xcccccccccccccccd`, `shr 2`, `and -8`, `*5`). A bucket other than the counter appends the key with no
call. Otherwise the dispatcher is called with `(exchange, tag, &key copy)` for tags 0, 1, 2, 3, 4 and the first
nonzero result appends; if all five are zero, `0x4716880(exchange+0x3c58, &key copy)` decides (nonzero appends).
The append copies 20 bytes to `ptr + 20*len`; a full Vec (`len == cap`) first calls slot `0x64e4d30` with a stack
copy of `(cap, ptr, len)`. At the end the folder (with `env` unchanged) is written to `out` and RAX = out.

Vectors: 498 (2,568 rows, 1,557 in the selected bucket, 2,383 kept; 5,571 dispatcher calls, 414 lookups). They
include the full short-circuit table (first nonzero tag 0..4 or none, listed or not, three counters), every counter
0..39, out-of-domain counters 40, 41, `2^63` and `u64::MAX` (nothing selected), edge key tails (`0`, `39`, `40`,
`u64::MAX`, `2^63`...), and folders that start empty, with slack, or full (663 grow calls). Every row checks the kept
keys, the exact call trace (which row, which tag, in order), the returned header and the env word.

Executed: 128 of the 128 instructions before the landing pad.

Target-side controls (records.json `mutation_controls`; changed vectors): key tail offset `+0x54` (411),
reciprocal low byte (27), bucket `jne` (455), tag-0 `jne` (413), second tag `1 -> 2` (396), lookup map offset
`+0x3c58` (249) and lookup `je` (249).

## Implementation and comparison

`src/l1-shared/src/sweep_valuation.rs` (MIT, independent) adds `SWEEP_BUCKETS`, `sweep_bucket` and `select_owners`:
the dispatcher and the lookup are closures, so a caller can plug in the tag models of this module.
`src/l1-shared/tests/sweep_selection_115.rs` replays all 498 rows of `sweep_selection_vectors.tsv` (kept keys and
call trace) and checks bucket boundaries and an out-of-domain counter. `rust_mutants.sh`: 7 of 7 one-rule mutants
fail the test.

The grow hook uses `max(2*cap, cap+1, 4)`; the capacity it returns is a hook choice, not a target observation.

## Results and limitations

- The keep predicate of the earlier CFG packet holds on executed bytes, including the short-circuit order. It is now
  implemented as `select_owners`; its output is the kind of owner list that `sweep_agents`
  (`src/node115-agent-erase-state/tracker.rs`) takes as input.
- Not covered: how `0x2a8ccc0` and the rayon bridge `0x29f97e0` split the rows and join the per-split Vecs, and
  what the rows at exchange `+0x968` are. Without that, the owner *set* that `0x2a8ccc0` returns is not yet
  reproduced end to end.
- No byte identity, no window, no gate change.
- Next question: the join and dedup in `0x2a8ccc0` after `0x29f97e0` returns (does it build a set, keep order,
  merge splits in order?), then the identity of the `+0x968` rows.

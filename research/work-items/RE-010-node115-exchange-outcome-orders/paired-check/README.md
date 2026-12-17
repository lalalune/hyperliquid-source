# RE-010 #3919 · Which paired spot status follows placement?

Exchange, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reviewed PR 11149 at aa3f809232a9bc21b84802f8733004e7b913e34c
(parent 3c116160eea0b2560bde5224d4a9bf564ead5d79) as text only.
Main had quote fallback and order admission but no reply status API.
The snapshot's first-fill rule agrees with the instructions below.
Its external paired price helper is absent on main. The independent
Rust model uses the parent module's singleton lookup and level view,
and decodes the price failure byte locally.

## Reproduce

Run at repository root with the vendored dependencies and versions
in offline.log. Only the Rust reconstruction runs.

```sh
p=research/work-items/RE-010-node115-exchange-outcome-orders/paired-check
make fde-index
bash "$p/probe.sh" > work/paired-replay.log
diff -u "$p/offline.log" work/paired-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui
Test results: 11/11 offline spot tests passed, including three new cases. Source and lockfile hashes are in offline.log.
Proof of change: With only the new tests added to 4c2c35d08eab012d912a2148d4ba052abc756ad8, `cargo test --offline --locked --manifest-path src/exchange/Cargo.toml --target-dir work/paired-check/build --test spot_orders` exited 101. before.log preserves the seven E0599 diagnostics. The same tests pass with the child module enabled.
Runtime logs: offline.log retains FDE ranges, selected raw instructions, relative relocations and test stdout. Symbol annotations are omitted. No operand masks.

### Static observations (ELF virtual addresses)

- Three indirect calls via 0x64e7ad8 compare AL with 0x25. The slot
  resolves to 0x3c090e0. Missing base mapping goes to 0x3c09265 (3).
  Only reply word 0x1a2 enters the 0x288-stride scan. The +0x260
  unsigned add branches on carry to a report via 0x64e4ea8, clamps to
  all ones, and continues. Order dword unequal to one then returns 5.
  Nonempty success loads +0x258 from the first record. Outcome miss
  reaches 0x3c09368 (4).
- 0x3c0933b and 0x3c09355 call 0x469f430 before testing either
  result. First failure wins. Non-singleton mapping returns error 0.
  0x469f72a selects asset inequality when the first record is present,
  otherwise the member index. For inverted books each nonzero level
  calls 0x3c06980 via 0x64e4ee8. 0x469f7e5 prefers the first error.
- The conversion repeats base and outcome resolution (3, 4), rejects
  two identical base tokens (1) or a non-singleton peer (0), then
  distinguishes greater than 100000000 (8) from equality (9).

### Interpretation and limits

As in the parent packet and RE-010-node115-exchange-placement-results,
we interpret the fields as asset, lots and bid then ask. PreparedOrder
encodes nonzero lots as tag one. None represents a failed placement.
Tests cover repeated overflow, missing and ambiguous mappings, empty
success, reversed members, competing failures and the unit boundary.
InvalidLayout models bounds failures on dense metadata. Sparse absent
books are empty. Map internals, native panic and reporting helpers,
caller rollback and integration into placement remain open. Next trace
how callers replace a pending reply. No byte match or gate claimed.

### Locked test replay

The integration run on 2d8f0b6cfa stopped before compilation because
`--locked` found the bridge dependency on node115-staking absent from
the exchange lockfile. Offline resolution added that dependency edge.
The resulting lockfile matches main at f22cbdf232. The 11 spot tests
passed locally and on the remote Linux build. The replay log differs
from the worker's initial result only in that lockfile hash.

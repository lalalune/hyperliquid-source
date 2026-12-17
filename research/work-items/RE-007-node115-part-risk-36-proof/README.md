# RE-007 #3916 · Cached margin comparison and conditional ID replacement

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Test base 6990db6907c5f0c2f17abdb2401d9f75268feab0 plus this patch.
Static analysis only. Addresses are original ELF VAs.

## Observations

The prior RE-001-node115-perp-tier-projection packet used 0x3f17df0
as resolver context. Following its caller explains which of the three
results in RE-007-node115-margin-comparison actually permits the store.

* At 0x4202ef0 the caller takes a pointer to row+0x38 and passes the
  current dword to 0x3cc7880. It passes the returned entry and a triple
  containing that same pointer to 0x3f17df0 at 0x4202f27.
* In the 297-byte entry FDE, tag 1 bypasses both resolution and comparison.
  A nonzero +8 word returns base + index + 0x38. Zero selects the checked
  ring index, with one capacity subtraction and value offset 4, stride 8.
* The other tag dereferences the captured pointer for EDX. Slot 0x64e6dc0
  resolves to 0x3c43150. The captured third word goes to RDI and the
  newly resolved stack view to RSI for 0x38b5600. AL reaches the tree
  insertion via EDX or the ring insertion via ECX. See the byte stores at
  0x3711505 (new leaf) and 0x4547857. The verifier enumerates eight CFG
  paths including three terminal bounds-call paths, without asserting
  that all are feasible for valid entries.
* 0x4202f2c compares the returned byte with 1. JNE skips the dword store
  through the original pointer. Inverting that branch in memory fails the
  semantic check even though decoding and the destination remain valid.

## Reconstruction and limits

I infer a comparison cache keyed by original table ID. The captured table
is the candidate. Only Higher (some higher limit and none lower) replaces
the ID. Mixed and NeverHigher leave it unchanged. In comparison_cache.rs
the resolver is supplied by the caller. The existing margin_table.rs
does both boundary searches and l1_map.rs supplies sorted ring/tree
storage and ranges. lib.rs exports the module. All use std only.

With candidate tiers (0,20),(100,10), moving the peer's second key to 99
creates a one-key advantage. Equal tiers block the write. A peer starting
at 19 and dropping to 10 at 101 crosses the candidate and also blocks it.
Both representations repeat the lookups with a resolver that would panic.
Tests include keys 0 and u32::MAX, a wrapped ring and a failed lookup
before insertion. A stable candidate and resolver per cache and valid
sorted unique keys are assumptions. The safe model excludes physical entry
layout, storage promotion/demotion, invalid internal indices, resolver
internals and other mutations in 0x4202c80.

No new registerable bytes or milestone credit. The earlier 876 versus 873
parent mismatch persists. An exploratory LLVM dead-argument elimination
and instcombine build reached 869 bytes with two different SETNE/copy
sequences. Neither build qualifies. The existing strict command
`CARGO_BUILD_JOBS=2 python3 research/work-items/RE-007-alt-margin-table-compare/rebuild.py --build work/r36/rebuild`
failed with "stored comparison differs". Anonymous LLVM names drifted
also with the original module list. folds.py reports all six differences,
requires identical saved compiler bytes and otherwise identical records,
and uses the original target check (eight 4-byte relocation fields per
481-byte fold, 449 compared bytes each). No instruction mask added.

## Evidence

Change types: non-ui

Test results: tests.log and static.log contain offline output. Run from root.

```sh
p=research/work-items/RE-007-node115-part-risk-36-proof
make doctor
make verify
python3 "$p/verify.py" | diff -u "$p/static.log" -
cargo +1.95.0 test --offline --locked -j2 --manifest-path src/node115-alt-trading-first-party/Cargo.toml
CARGO_BUILD_JOBS=2 python3 "$p/folds.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: the crate now consumes all three comparison results at
the logical entry and write boundary. The static verifier decodes seven
FDEs, checks selected operands, xrefs and the entry CFG. Rust tests check
the inferred behavior independently. No target execution or full caller
identity is claimed.

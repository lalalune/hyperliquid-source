# RE-010 Node #115 `action-wire`: `rmp_signable` Set B Constructors and ABCI Order Extend

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Independently authored offline Rust 1.95.0 ThinLTO rebuilds (zero `crates.io` downloads; vendored workspace crates only) matching 3 complete first-party `action-wire` FDEs (3,031 bytes total, 2,837 raw-equal, 2,823/2,823 fixed-equal outside 52 ELF relocations, 0 non-relocation diffs):

1. `0x36aa9a0..0x36aade6` (1,094 B, 1,012 raw-equal, 1,006/1,006 fixed, 22 relocs) — `l1/src/action/rmp_signable.rs:14:55` `Agent` preimage/keccak constructor (closes `action-wire` Set B #1).
2. `0x3c267e0..0x3c26bec` (1,036 B, 963 raw-equal, 956/956 fixed, 20 relocs) — `l1/src/action/rmp_signable.rs:14:55` `SendMultiSig` preimage/keccak constructor (closes `action-wire` Set B #2).
3. `0x3d98140..0x3d984c5` (901 B, 862 raw-equal, 861/861 fixed, 10 relocs) — ABCI order encoding `Vec::extend_desugared` (Set C).

## Reproduce & Verify

```bash
bash research/work-items/RE-010-node115-agy-wire-signable-and-votes/build.sh work/agy-wire-b2-out
python3 -B research/work-items/RE-010-node115-agy-wire-signable-and-votes/verify.py --extract work/agy-wire-b2-out
python3 -B research/work-items/RE-010-node115-agy-wire-signable-and-votes/verify.py --check
python3 -B -m unittest tests.test_agy_wire_signable_and_votes_115 -v
```

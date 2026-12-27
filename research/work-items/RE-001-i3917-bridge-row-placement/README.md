# RE-001 · #3917 · Three serializer placements from the bridge scope audit

Node #115 Linux x86-64, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `25c72939ddb3192ab649c4a78fd7a04572ad13dd`. All addresses are ELF VAs.

The [scope audit](../RE-001-node115-identity-gate-scopes/missing.tsv)
lists three possible bridge writers with 168 unequal bytes in address fields.
How many fields can be placed using another function, and which still depend
on a prior measurement of the same body?

| Function | Bytes | Raw before | After placement | Other sites | Same body |
| --- | ---: | ---: | ---: | ---: | ---: |
| `0x5afcc70` UserUsd | 402 | 355 | 402 | 11 | 2 |
| `0x5afd6b0` UserNonce | 402 | 355 | 402 | 11 | 2 |
| `0x44d46b0` pretty u/n | 770 | 696 | 770 | 15 | 5 |
| Total | 1,574 | 1,406 | 1,574 | 37 | 9 |

All three previously matched outside 46 four-byte relocations. No field is
masked in the new comparison. These are **target-assisted placements**.
The peer addresses also come from #115 measurements. Independent link
placement remains open for all three. The registry keeps every original
row in `prior_candidate`, with its unplaced section and relocation list.
The foundation allocation, vendored-crates tag, denominator and gates stay
unchanged. The audit's type attribution is an open question.

## Evidence

[verify.py](verify.py) starts from the digest-pinned Rust objects in the
[unit sweep](../RE-001-node115-unit-sweep/README.md) and
[pretty row](../RE-001-i3929-pretty-un-row/README.md). For each four-byte
zero operand it computes the signed displacement as destination minus
(field VA + 4), using the slot address for GOT references. It constructs
all three candidates before opening the capture. It then verifies each
destination at its witness site, each FDE, the original comparisons, key
data and the full placed bytes. [records.json](records.json) identifies
every witness by function and operand offset.

* The two six-unit writers share ten placements each with `0x5af8de0`.
  The USD entry call also uses the symbol at `0x5afe610+246` and the
  nonce writer's first key uses `0x5afda20+82`. These are selected
  sibling sites. Symbol equality alone cannot choose a placement.
  The original measurements still supply the USD writer's two key
  offsets 81 and 212, and the nonce writer's offsets 212 and 228
  (second key and entry helper).
* The pretty writer shares 15 destinations at corresponding offsets
  with [RetiredSigner](../RE-008-staking-retired-json-3c39420/README.md)
  at `0x3c39420`. The two keys at offsets 87 and 222, decimal call at
  304 and overflow locations at 747 and 760 use the pretty row's own
  earlier measurements. This comparison does not identify the row type.
* Negative controls replace the USD entry call with the nonce helper,
  the nonce key with the other literal `u` at `0x7d1144`, and the pretty
  decimal call with the retired writer's helper. All three fail raw
  equality even though the affected bytes are inside the old masks.

## Offline reproduction

Linux x86-64, rustc 1.95.0 (59807616e), Python 3.12.3, pyelftools 0.33,
Capstone 5.0.7. Run from the root with the pinned dependencies available.
The archived replay needs only Python and the repository. Use fresh
output directories for the two object builds. No node or probe runs.

```sh
p=research/work-items/RE-001-i3917-bridge-row-placement
u=research/work-items/RE-001-node115-unit-sweep
h=research/work-items/RE-004-i3908-p02g-order-core-pretty/harness
export CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0
python3 -B "$p/verify.py"
for i in 1 2; do
  out="$PWD/work/bridge-row-$i"
  SWEEP_UNITS=6 RUSTC_WRAPPER="$PWD/$u/units.sh" CARGO_TARGET_DIR="$out" \
    cargo +1.95.0 build --message-format short --release --offline --locked --manifest-path "$h/Cargo.toml"
  python3 -B "$p/verify.py" --objects "$out/release/deps"
done
make fde-index
python3 -B research/work-items/RE-001-i3929-pretty-un-row/verify.py
python3 -B tools/run_tests.py tests --only tests/test_bridge_row_placement_115.py tests/test_residual_unit_sweep_115.py tests/test_pretty_un_row_115.py tests/test_identity_gate_scopes_115.py
sha256sum -c "$p/MANIFEST.sha256"
```

The fresh six-unit builds check the entire section and relocation geometry
of both writers. The pretty row's existing verifier rebuilds its section
and checks its original destinations. [offline.log](offline.log) gives the
results. Next, determine the owners of the parent collections and recover
the link layout that distinguishes duplicate literal and helper addresses.

## Who writes the two u/n rows?

[paths.py](paths.py) checks both writers against the same three named
withdrawal fields in the two Bridge2 serializers. Run `python3 -B
research/work-items/RE-001-i3917-bridge-row-placement/paths.py` for
[the six paths](paths.log). The inputs below are offsets from the
receiver of `0x5afb5a0` and `0x44d27a0`. The instructions take the
same offsets in both copies.

| Field | Offset | To 0x5afd6b0 via | To 0x44d46b0 via |
| --- | ---: | --- | --- |
| withdrawal_signatures | 0x80 | 0x5036fe0 | 0x4626710 |
| withdrawal_finalized_votes | 0xb8 | 0x5057210 | 0x461ad50 |
| finished_withdrawal_to_time | 0x1a0 | 0x5011390 | 0x46250e0 |

The two leaf functions write one-byte keys `u` and `n`. For `u` they pass
row+8 with lengths 20 and 42. For `n` they load the first eight bytes of
the row directly or through `0x506b0f0`. All six rel32 calls found to the
two entries in .text decode at instruction boundaries and all six reload
the row from rsp+96. Redirecting the first root call in either family to
the second wrapper is detected even though that path ends at the same leaf.

This supports the audit's UserAndNonce inference independently of registry
owner labels. It establishes a static path through each named field, not
runtime reachability or an exhaustive set of holders. Indirect calls and
other compiled instances are outside the scan.

# RE-001 #3929 — MessagePack balances and fee volumes under user_states

Static Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 8310eb9258. Three empty-attribution rows in
RE-001-node115-fde-residual-ledger-s3. No gate request.

## Observations

Addresses are ELF VAs with exclusive ends. Each .text FDE covers one
compiler function. comparison.json contains the target bytes, both
hashes, raw differences, decoded caller sites, references, CIE and
CFA programs. bodies.bin contains only unlinked compiler output.

| Extent | Keys | Direct sites checked | Raw equal | Equal outside calls |
| --- | --- | --- | --- | --- |
| 0x3674bc0..0x3674d9d | a c | 0x41c2b18 | 453/477 | 445/445 |
| 0x3675580..0x367575d | s r | 0x3bea90e, 0x3bff586, 0x41c32d8 | 453/477 | 445/445 |
| 0x3bfff90..0x3c00230 | t h e | 0x41bfc78 | 639/672 | 628/628 |

0x3c13fa1 loads user_states from 0x7b9caf with length 11. The call
at 0x3c13fd2 passes the field at +0x3f0 to 0x417a2c0. Its call at
0x417a6f4 enters 0x3bff1d0. This writer emits one-byte keys b, D and S
at 0x3bff31e, 0x3bff459 and 0x3bff570. Follow b through 0x4194940 and
0x41bfb40 to the three-word writer, D through 0x414df50 and 0x41c29e0
to a/c and S directly to s/r. Independently, 0x44f886e loads the
34-byte daily_exchange_scaled_and_raw_vlms key at 0x7d1a50. This path
goes through 0x41845b0 and 0x41c31a0 to the same s/r writer.

Each writer counts nonzero words, tests serializer byte +0x1b, emits
map or array length, skips zero values and emits 0xa1 followed by the
literal key in named mode. The unsigned values go to 0x3d51450.

## Inference and comparison

These routes and keys support AddCrossScaledVlm and ScaledAndRawVlm
in fees, and UserBalance in assets, consistent with the type assignments
in RE-002-node115-trading-state-encoders. The Rust probe extends the MIT
RE-001-node115-fee-volume-writers probe with the three-word balance,
boundary tests and vendored rmp 0.8.14. No historical manifest is inferred.
The serializer uses serde 1.0.229 and rmp-serde 1.3.0. With four probe
units this version gave 459, 459 and 645 bytes. With three units two
clean builds agree. Tests cover 121 inputs per pair, 343 balances,
zero omission, marker boundaries, named and positional forms, seven
initial named buffer capacities and record sizes.

All three qualify by relocation. None is raw equal. Only compiler
PLT32 operands of width four with addend -4 are excluded. All 27
resolve to the checked map length, array length, unsigned integer and
reserve entries. Each stable byte mutation fails. Mutating any call
operand survives masking and fails the destination check. Exchanging
the pair writers fails. Unwind matches without LSDA and a shortened
range fails for each row.

These are distinct placements of the shapes at 0x4d764f0, 0x4d77290
and 0x4d79060. The latter three get no new credit. The target_peers
comparison checks the different call destinations recursively. The
map, array, integer, reserve and growth helpers agree instruction for
instruction except for calls into the corresponding copies. The two
78-byte leaves at 0x3d52310 and 0x57d0b20 agree raw. Indirect calls
resolve to identical slots with relative relocations to FDE starts.
This graph comparison is separate from the compiler measurement.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0 (59807616e),
LLVM 22.1.2, Python 3.12, Capstone 5 and two fresh directories directly
under work/. build.sh uses offline locked Cargo, checked release ThinLTO,
16 dependency units and three probe units. Only independent tests run.

    set -eo pipefail
    p=research/work-items/RE-001-node115-residual-user-volumes
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    bash "$p/build.sh" work/volume-left
    bash "$p/build.sh" work/volume-right
    python3 "$p/check.py" work/volume-left work/volume-right | diff -u "$p/offline.log" -
    python3 tools/byte_window_overlaps.py
    make verify catalogue-check

Append --register to the check.py command and run make catalogue for
initial registration.

## Remaining gaps

The probe reserve also qualifies locally. Map and array helpers measure
488 versus 291 bytes each, and write_uint measures 926 versus 901.
See RE-002-node115-rmp-encode-link for separate helper evidence. No
helper, parent, vtable, whole-ELF placement or transitive unwind credit.
Original field names, units and business rules remain unresolved.
Next recover the b and D map default checks and cleanup in 0x3bff1d0.

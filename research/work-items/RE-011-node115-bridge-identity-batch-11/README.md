# RE-011 · #3917 · Bridge2 tracker serializer call paths

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `4a85b6cba`. Can the three copies of each of the four
[tracker fields](../RE-011-node115-bridge-identity-batch-10/) be
placed without using any of their own instruction bytes?

## Observations

The three parent state serializers at ELF VAs 0x291e600, 0x44d2370
and 0x5afb950 identify their field helpers through direct calls.
[Verification](verify.py) clears all twelve complete FDEs from a private
copy of .text. The rest of the placement search receives that copy and
the ELF section and frame coordinates. Each parent's +0x89 call selects
its own string writer. Its inline dvs key anchors a contiguous sequence
through bal. The four names in that sequence locate all literal operands.

Among 585 and 600 byte FDEs, the group calling the selected string
writer at +0x94 and loading name, hsc and i contains four members per
parent. Calls at +0x212 or +0x221 reach container writers. Their calls
at +0x382 (2120 bytes) or +0x3aa (2320 bytes) distinguish these paths.

| Field | Observation outside the compared code |
| --- | --- |
| withdrawal_signatures | qst, N, Q, vts in instruction order. The +0x11f call reaches a writer with destination and usd. |
| withdrawal_finalized_votes | qst, N, vts, Q in instruction order. |
| validator_set_signatures | qst, N, vts. The nested vks and hvs writer multiplies by 104 at +0x101. |
| validator_set_finalized_votes | qst, N, vts. The nested vks and hvs writer shifts by five at +0xff. |

For the last two, the +0x23a call leads to a +0x2e5 call then
+0xd4 call in the first two copies. The third uses a +0x305 call
then a +0xe2 tail jump. [Records](records.json) include every path.
For example 0x36842c0 reaches 0x4160910, 0x36811f0, 0x4170970,
0x41d0c00 and 0x36799d0. Instruction order describes code layout.
It does not establish wire order or exhaustive variant coverage.

## Inferences and limits

The assignment to fields uses those observed distinctions, including
the address and amount payload and different vote element strides.
The classifier was developed on this capture. Withholding the bodies
tests its sufficiency for placement on #115 only. The helpers' Rust
types, deeper serializer implementations, exception metadata and
original linker order remain open. No first-party or gate increase.

## Evidence

[Batch 10](../RE-011-node115-bridge-identity-batch-10/) retains the
original compiler outputs, per-object relocation tables and controls.
The verifier rebuilds them offline, checks the bytes, and places only
their three 32-bit RELA fields each with signed S + A − P. All object
fields are initially zero. Across 12 full FDEs, 960 of 1104 bytes were
equal initially and 1104 after placement with zero masks. Shifting
each of 36 bindings individually and substituting the other same-family
tracker in each of 12 comparisons is rejected.

Python 3.12.3, GNU objdump 2.42 and Rust 1.95.0 with opt-level 3,
checked overflow and one codegen unit. No probe or node execution.

```sh
p=research/work-items/RE-011-node115-bridge-identity-batch-11
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x36799d0 --stop-address=0x3679c6c artifacts/node/115/hl-node
python3 -B "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/bridge/Cargo.toml
make reproduce
make catalogue
make verify test catalogue-check
```

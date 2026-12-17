# RE-005 #3912 · Order grouping in the serde Content serializer

Component `action-wire`, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `fcc150e3f9`. All addresses are ELF virtual addresses.

## Evidence

Change types: non-ui

Proof of change: Two OrderAction serializers have direct calls to
previously unregistered 247-byte FDEs. At +119 each function reads the
u32 payload at +4 and saves it in a stack temporary. It also writes
the discriminant 3 at rsp+8. The [Rust probe](driver.rs) converts a cloned
Grouping to GroupingSerde and passes the resulting PriorityRate by
reference. Serializing GroupingSerde directly leaves the original payload
in place and gives two 234-byte functions in the same build configuration.

Test results: [records.json](records.json) has two normalized matches,
zero raw-equal and zero unequal bodies. Each linked function has 207/247
raw-equal bytes and 207/207 equal outside its ten four-byte relocation
fields. Both FDEs match their respective compiler ranges and CFI after
the initial PC. Neither has an LSDA.

Runtime logs: [offline.log](offline.log) records the two clean builds,
direct control, two Rust tests and five Python tests. The checkout prefix
is stripped from build warnings. Only local Rust tests ran.

| OrderAction call instruction | Grouping range, end exclusive | Relative table |
| --- | --- | --- |
| 0x2d43a1d | 0x241bba0..0x241bc97 | 0x5eca44 |
| 0x2d434cf | 0x241bca0..0x241bd97 | 0x5eca54 |

## Destination evidence

[rebuilt.bin](rebuilt.bin) concatenates both original compiler functions
in increasing address order. Each has a distinct table. The two
instantiations implement the same operation. The ordering is deterministic
and does not identify which error type #115 uses at either site.

[verify.py](verify.py) checks the following references on both images.

* PC32 at +8 points to a table with entries relative to its base.
  Tags 0 through 3 resolve to function offsets 21, 198, 70 and 119.
* The other eight PC32 fields reference GroupingSerde four times and
  the names na, normalTpsl, positionTpsl and p. The three unit cases
  return Content tag 0x12.
* PLT32 at +185 calls ContentSerializer::serialize_newtype_variant.
  The linked symbol's complete 287-byte body matches 0x250dbf0 outside
  its own ten RELA fields. Both helper bodies reference PriorityRate
  at +97. The verifier checks the helper's allocation and panic GOT
  destinations and the calls to Content drop and unwind resume. There
  is no helper credit or transitive unwind claim.

Controls change every linked field's kind, addend and displacement, every
target operand and every unmasked byte. Python tests swap literal and jump
destinations, replace the PriorityRate name, truncate the archive and
redirect the helper. Rust tests use synthetic JSON and MessagePack values.
The outer tagged enum only induces serde Content buffering. Its schema has
no target claim. The conversion is an inference. The full OrderAction
layout, other serializers and component identity remain open.

## Offline reproduction

Use Python 3.12 and Rust 1.95.0 on Linux x86-64 from the repository root.
[build.sh](build.sh) selects the vendored RE-010 rmp 0.8.14 harness, a
fresh Cargo home and target per build, edition 2021, optimization 3,
ThinLTO, 16 codegen units, overflow checks and --emit-relocs.
Whole ELF hashes can depend on the checkout path and linker.

```sh
d=research/work-items/RE-005-node115-wire-low-grouping
CARGO_BUILD_JOBS=6 bash "$d/build.sh" work/grouping
python3 -B "$d/verify.py" --build work/grouping
python3 -B -m unittest -v tests/test_action_wire_low_grouping_115.py
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
```

Omit --build to replay the archive. Add --write to --build to generate the
two evidence files from the duplicate build.

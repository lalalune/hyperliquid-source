# RE-007 #3916 · Check the 126-byte risk bracket against its caller

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The historical [risk inventory](../RE-007-node115-risk-mapped-inventory/inventory.tsv)
includes uncompared `other_risk` brackets at 0x38b6670 and 0x3be0d40.
The former has independent margin reader evidence. The latter has a
multisignature caller. Exclude the latter from confirmed risk ownership.
It stays unregistered. No change to a denominator or gate.

## Evidence

- Change types: non-ui
- Proof of change: the 126-byte FDE 0x3be0d40..0x3be0dbe has one
  incoming E8 candidate in .text and none for E9. Decoding the complete
  caller validates the instruction at 0x320065b. No R_X86_64_RELATIVE
  in .rela.dyn points to the reader start.
- Test results: Python 3.12, Capstone 5.0.7 and pyelftools 0.33. All
  twelve controls rejected. The positive control replays the
  [margin reader](../RE-007-i3916-risk-margin-reader/README.md) with
  two independent Rust 1.95.0 offline locked builds, seven more controls
  and three Rust tests. No byte comparison of the multisignature reader.
- Runtime logs: [offline.log](offline.log) records the two static checks,
  the candidate body, its call sites and both labels. Workspace prefixes
  are shortened. The captured program was never run.

```sh
d=research/work-items/RE-007-i3916-risk-bracket-3be0d40
python3 "$d/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/node115-risk-margin-reader/Cargo.toml
sha256sum -c "$d/MANIFEST.sha256"
```

## Observations

In the caller 0x31fe860..0x32010cd, 0x320092d references 0x6464360.
A RELATIVE addend points to 0x7948b7 with adjacent length 38, naming
`struct MultiSigVecData with 5 elements`. This independently checks the
[decoder census](../RE-001-node115-decoder-type-names/functions.tsv).
The same caller invokes 0x333c8c0 at 0x31fef5f. The bracket's only call
at 0x3be0d50 also selects 0x333c8c0. Both the bracket and caller compare
the returned tag with 9.

Within 0x333c8c0, the call at 0x333c9ec enters 0x3eeac30. At 0x3eeac47
that function loads the vtable address 0x647afa0. Its first three words
are 0, 0, 1. The RELATIVE entry at +24 resolves to FDE 0x3f14770,
which references the ten bytes `byte array` at 0x945129.

## Limits

These edges support a byte-array decoder used by MultiSigVecData.
They cannot distinguish an application wrapper from generic library code,
rule out indirect callers, or identify the original Rust field type.
The scan covers E8/E9 rel32 and RELATIVE addends only. References outside
the assigned slice are checked solely as evidence for this bracket.

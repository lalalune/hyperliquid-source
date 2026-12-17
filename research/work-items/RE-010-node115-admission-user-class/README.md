# RE-010 · User class admission at 0x2c206b0

Issue #3924, action-dispatch. Linux x86-64 node #115 only.
`artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `662a2878866456dd0d30bd5375fcb6f50a499665`. Offline analysis only.

## Observations

The 92 central [handler bodies](../RE-010-node115-dispatch-admission/calls.tsv)
each contain one direct call to this second shared check. The verifier
decodes them to their FDE ends and checks the sites against that census.
In this function the iterator consumes the selection. The table at 0x60a744
contains five signed offsets from its base.

| Key | Destination | Class contribution |
| --- | --- | --- |
| DEX | 0x2c2082b | Call 0x4527670 with the index and reducing flag |
| Market | 0x2c20806 | Perp divides the index by 10,000 before the same call. Spot uses 0x3c49e70 |
| Token | 0x2c207a0 | Call 0x3c07600 |
| Outcome | 0x2c208b3 | True |
| Explicit | 0x2c2081e | Invert bit zero |

Both [spot helpers](../RE-010-node115-admission-spot-classes/README.md)
skip the contribution on zero and contribute true otherwise. The DEX
result uses 0x1a2 for success and carries the class at +2. At 0x2c208b3
a mismatch between contributions yields 0x19f before the address tests.
No contributions, the all-zero user and a hit at 0x4200710 skip the write.
The lookup at 0x2c20971 uses exchange +0x968. A miss returns 0x36.
The hit drops the unused error and checks byte +0x3d. Value 2 accepts
a first assignment. Equal values succeed and a conflict yields 0x1a0.

## Reconstruction and limits

[main.rs](main.rs) is a Rust ABI comparison for the existing
[production check](../../../src/action-dispatch/src/checks.rs). It compiles
the production Market and AdmissionKey declarations with a native layout
projection. The initial local array comparison used scalar ORs. Comparing
against a default user across a module boundary reproduced the zero stores
and packed byte comparisons. A separate assignment method after the
fallible lookup reproduced the three return paths. Names and types are
inferences. The 112-byte error representation reserves storage for the
union and encodes its tag range. It does not describe every payload.
Only the caller is measured. The external Rust declarations are never
linked or run. The allocator, user-map hasher, error destructor and
downstream approval effects remain outside this result.

The target FDE covers 0x2c206b0..0x2c20a84. The unlinked Rust FUNC
also spans 980 bytes. Of these, 925 agree raw and 924/924 agree outside
the 14 four-byte PC32, PLT32 and GOTPCREL fields with addend −4. Placing
all fields reproduces every byte. The verifier checks the five dynamic
slots, the resume PLT import, all five jump-table relocations and their
branch destinations separately. The 40-byte LSDA at 0x26d898 agrees
without relocation. The object FDE is 88 bytes versus 84 at 0x118b024.
Its instruction stream has four additional trailing zeros. No metadata
or callee bytes enter the text count. No gate change.

## Evidence

Change types: non-ui

Test results: Two fresh Rust object builds agree. Four Python tests
check the complete body and reject altered operands, masks, jump
targets, class checks, cleanup and truncation. Five Rust tests include
the mixed-class precedence and complete optional user byte matrix.

Proof of change: [Comparison, relocations and callers](records.json)
and [unlinked compiler output](rebuilt.hex).

Runtime logs: [Offline build and focused tests](offline.log). Dependency
warnings and Cargo test launcher output are omitted. Use Python 3.12.3,
Capstone 5.0.7 and the locked admission dependencies cached locally.

```sh
p=research/work-items/RE-010-node115-admission-user-class
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest -v tests.test_action_dispatch_user_class_115
cargo +1.95.0 test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test spot_classes
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

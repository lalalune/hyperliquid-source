# RE-011 · #3917 · Bridge EventType JSON decoder

Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `c65a94c36b`. This packet adds the previously unregistered 749-byte
FDE at ELF VA 0x291f360..0x291f64d. It makes no gate change.

## Observations

The enclosing reader at 0x1ecde20 calls this entry at 0x1ece56f and
0x1ece7f2. After whitespace the decoder branches on a quote or opening
brace. The two variant_seed bodies call the same bridge field visitor
at 0x2864e60. Its six-name error list at 0x643e050 resolves through
.rela.dyn. Index four is FinalizedValidatorSetUpdate and index five
is RequestedValidatorSetUpdateEvent. Omitting the Event suffix fails.

The string table at 0x5fd528 selects six byte stores and one error arm.
The object table at 0x5fd544 selects six calls to the unit payload reader
or a seed error. The latter path restores the recursion counter when
enabled. On a successful unit read, the decoder skips whitespace and
requires a closing brace (0x291f5a2). The tables are checked separately
from .text and receive no window credit.

## Comparison

The independent derive in lib.rs uses the repository's Serde 1.0.229
and serde_json 1.0.152 with raw_value and unbounded_depth. The probe's
Id is a harness to instantiate the reader. Its other field types are
outside the comparison. The serializer names and version labels in
existing helper records do not establish original crate revisions.

An initial slice-reader experiment differed at offsets 172, 179, 192,
460, 467 and 481. The flag and depth offsets were 56 and 57 versus
72 and 73. StrRead resolved all six. With serde_json 1.0.154 the
discard overflow Location pointed to read.rs line 597. Version 1.0.152
also reproduces the captured line 570 column 9 and de.rs line 1882
column 17. The verifier remaps the local crate prefix to serde_json
and compares the crate-relative source paths, line and column.

[records.json](records.json) records 83 raw differences in 84 bytes
of RELA fields and zero in the remaining 665 bytes. All 21 fields in
[event.o.bin](event.o.bin) remain unplaced. The checker resolves two
table bases, three Locations, four rust-core GOT calls, the
_Unwind_Resume PLT jump through 0x64ee178 and eleven direct calls
including JSON error cleanup. Dependencies receive no bridge credit.
It checks all 14 table relocations against instruction boundaries.
The exception metadata and surrounding EthEventId reader remain
outside the claim. A next question is how the caller handles the
event field in its map and sequence branches.

## Evidence

Change types: non-ui

Test results: Linux x86-64, Rust 1.95.0, pyelftools 0.33, Capstone 5.0.7.
Two clean ThinLTO builds agree. Two probe tests cover twelve successful
and seven invalid inputs. All 138 bridge tests and both closure tests passed.

Proof of change: The full FDE has one registration after the change.
The verifier rejects an ordinary byte flip, all 21 destination changes,
14 altered arm targets and four redirected call sites.

Runtime logs: [offline.log](offline.log) records the zero and one overlap
counts and the Rust and closure test output. No captured binary was run.

```sh
d=research/work-items/RE-011-i3917-bridge-event-json
python3 "$d/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path "$d/Cargo.toml"
cargo +1.95.0 test --offline --locked --manifest-path src/bridge/Cargo.toml
python3 -m unittest tests.test_bridge_closure_115 -v
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

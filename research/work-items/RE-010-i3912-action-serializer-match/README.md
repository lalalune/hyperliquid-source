# RE-010 · #3912 · Action serializer dispatch to the child writers

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `b818f9796`. The [tag study](../RE-010-action-serialize-tag-dispatch-115/README.md)
identified four dispatchers with indirect results. This packet compares
those four FDEs from the first instruction through each return. The
first is the serializer in the action-wire closure dossier.

| FDE | Table | Payloads passed by value | Raw equal | Equal outside RELA |
| --- | --- | --- | ---: | ---: |
| 0x2bce570..0x2bd0ee5 | 0x60974c | SpotUser u32 | 8,776/10,613 | 8,765/8,765 |
| 0x36b3f80..0x36b68fd | 0x79a0cc | ValidatorL1Stream words 1 and 2 | 8,838/10,621 | 8,773/8,773 |
| 0x4d84400..0x4d86d76 | 0x914824 | none | 8,861/10,614 | 8,766/8,766 |
| 0x4d86d80..0x4d896f6 | 0x914994 | none | 8,861/10,614 | 8,766/8,766 |

## Evidence

Change types: non-ui

Proof of change: `src/action-wire/src/variants.rs` constructs the
four string slices and retains the supplied serializer. Unit arms also
supply their own struct name. [generate.py](generate.py) specializes the
typed [action-dispatch enum](../../../src/action-dispatch/src/dispatch.rs)
using the [existing 240-byte carrier and constructors](../RE-010-node115-dispatch-switches/README.md).
The generator uses the Rust schema only. It never reads target instructions,
arm addresses or call destinations.

One context local shared across the match permits reuse of the stack
slot at rsp+8. Combining three pairs of child receivers before compilation
shortened the first body to 10,547 bytes. Distinct typed callbacks retain
the arm identity. The linked binary has 90 call instructions per FDE and
87 distinct destinations, including a common unit handler. All 92 table
slots independently relocate to the expected arm starts.

Test results: [verify.py](verify.py) checks whole STT_FUNC sections,
the target digest and exact .eh_frame extents. It verifies all four-byte
fields against the decoded instruction offsets. Each object supplies
372 PC32 fields (table and strings) and 90 PLT32 fields, all addend −4.
All referenced string bytes must agree. Each callback must name the
selected receiver and the target call must reach an FDE start.
Placing the fields gives 42,462/42,462 equal bytes. The two borrow
copies share the same object. [Records](records.json) and
[raw objects' function bytes](rebuilt.hex) preserve hashes, differences,
bindings and table offsets. No table data receives code credit.

Runtime logs: [Offline verification](validation.txt) includes two builds
for each mode. Each tested rlib contains the compared object. The
[cases](cases.rs) cover all 92 variants, 134 vote discriminants, two
SpotUser and two stream boundary cases, each with two serializer handles.
The static model tests 227 tag words per FDE including the first
out-of-range word. The full crate test also checks every string tuple,
unit name and writer handoff against the captured arm rows.

Only reconstructed code ran. [writer.rs](writer.rs) reports the child
call, field address or argument values. This establishes dispatch up to
the call boundary. The original backend types, child writer identities,
opaque payload contents and the direct-result copies are outside scope.
Component identity remains open.

Reproduce with Python 3.12, pyelftools 0.33, GNU ar and Linux x86-64
rustc 1.95.0 (LLVM 22.1.2, edition 2021, opt-level 3, ThinLTO,
overflow checks on).

```sh
d=research/work-items/RE-010-i3912-action-serializer-match
python3 -B "$d/verify.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --offline --locked --manifest-path src/action-wire/Cargo.toml
python3 -B -m unittest tests.test_action_tag_serialize_115
```

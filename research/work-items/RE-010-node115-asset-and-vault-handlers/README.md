# RE-010 · Asset selection, vault modification and error forwarding

Target Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses below are linked VAs. Offsets are relative to the payload after
the eight-byte action tag.

| Index | Central handler | Selection | User at final call | Destination | Non-relocation differences |
|---:|---|---|---|---|---:|
| 37 | 0x2c13e70 | asset at +8 | reference | 0x25c0200 | 374 |
| 38 | 0x2c09400 | asset at +24 | copy | 0x285e890 | 373 |
| 39 | 0x2c11af0 | asset at +4 | reference | 0x25bfd90 | 374 |
| 89 | 0x2c0bfa0 | asset at +80 | copy | 0x285d440 | 373 |
| 43 | 0x2c1a3f0 | Dex(0) | reference | 0x2bde430 | 0 |
| 90 | 0x2c15b40 | Outcome | copy | 0x283c2d0 | 5 |

## Which bytes does the wrapper forward?

At 43 the prior-key rejection and both shared checks precede a copy
of 22 bytes. A qword from payload +14 and a vector from +0 supply the
overlapping copy on the stack. The sink takes the exchange, original
user and copied payload. The wrapper converts result tag 0x1a2 to
success 0x0e and otherwise returns 0x0f with the error. The rebuild has
the same 1,341-byte extent and all 1,273 non-relocation bytes agree.
1,277 bytes agree raw. Only this comparison enters the byte registry.

At 37, 38, 39 and 89 the wrapper passes the exchange, two words 0 and 1,
and a 32-bit asset to 0x2785b80. The one-element Rust array iterator in
`handlers.rs` produces that layout. On a non-0x1a2 selector result, the
wrapper stores the two-byte tag from AX at output +0x10 and 110 bytes
from stack +0x42 through +0xaf at output +0x12 through +0x7f. It stores
0x0f at output +0 and goes to the return sequence. The first 30 of
those 110 bytes pass through a scratch area using two 16-byte moves
with a two-byte overlap. The other 80 come straight from the selector.

The two instruction schedules differ in this block. The unequal lengths
shift later instructions by two bytes until loop alignment. This explains
the large count of differences at fixed offsets. The verifier tracks each
byte's origin through the vector registers, rejects conflicting overlapping
writes and checks the scalar tag stores and exit. Outside the 18 vector
instructions it compares the ordered instructions with internal edges
resolved to instruction indices, NOP widths ignored and bound reference
operands considered separately. This check assumes the observed aligned
stack and a disjoint output. It does not prove arbitrary aliasing,
unwind behavior or register liveness outside the observed return path.

At 90 the five differing bytes are at relative offset 0x438. The target
jumps back to the store at +0x263. Rust emits a second store of byte 0x0f
before the jump to +0x473. Both reach the same return pointer setup.
The verifier checks both paths and every other byte outside references.

## Comparison limits and replay

Six complete .eh_frame FDEs are compared with six rustc STT_FUNC sections.
Of 8,114 target bytes, 6,259 agree raw. No function is raw-equal. One
matches after accounting for relocations and five remain unmatched.
The 94 reference operands are actual four-byte PC32, PLT32 or GOTPCREL
fields with addend -4. Their symbols and linked destinations or slots
are checked separately, including the direct-switch cross references.
The structural checks above never alter the comparison masks.

The locked ad_val_ref harness and its prior license inventory come from
RE-010-node115-action-dispatch-logic-byte-matches. The key types, set
insertion and conversion are from RE-010-node115-single-key-handlers.
The verifier names the unit reply at tag 14, expands the opaque action
carrier to allow the largest asset offset, and compiles the new typed
entry points. These projections establish only fields observed here.
The hash, admission calls, selector at 0x2785b80 and final sinks have
opaque implementations. Whole-module identity remains open.

`records.json` retains the six raw comparisons, all offsets, references
and hashes. `rebuilt.hex` holds unlinked Rust output. Rebuild with rustc
1.95.0, ThinLTO, 16 codegen units, optimization level 3 and checked
overflow. Use `--deps path/to/release/deps` to reuse the locked workspace.
The default compares the saved object sections. Only `--write` replaces them.

```sh
python3 research/work-items/RE-010-node115-asset-and-vault-handlers/verify.py
python3 research/work-items/RE-010-node115-asset-and-vault-handlers/verify.py --rebuild
python3 -m unittest -v tests.test_action_dispatch_asset_and_vault_115
(cd research/work-items/RE-010-node115-asset-and-vault-handlers && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Test results: Both offline rebuilds and two comparison tests passed.
`validation.txt` contains versions, working tree base and command output.

Proof of change: The tests mutate the asset and iterator, scratch write,
result tag, shared branch, vault payload copy and 24 call operands. They
also pin the five negative comparisons independently of the positive one.

Runtime logs: `validation.txt` records the static analysis. No captured
executable was run.

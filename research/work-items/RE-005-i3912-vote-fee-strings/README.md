# RE-005 #3912 · Fee schedule key escapes and tree cleanup

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static follow-up to [the fee schedule reader](../RE-005-i3912-vote-fee-json/)
at 05285bcfb5. Its original build compared 1,069 bytes against the
619-byte StrRead function. Its tree destructor also differed at 14 fixed bytes. Can both paths agree in one link?
This uses existing windows without adding coverage or changing gates.

## Dispatch

The call at 0x52690aa in the eight-field reader uses slot 0x64e08f8.
Its ELF relative relocation selects 0x5c56b60. The compiled reference
is StrRead::parse_str. At 0x5c56ba2 the target sets esi to 1 before
calling 0x5c55f50 at 0x5c56baa. Its 84-entry jump table at 0x946230
includes the single-byte escapes and the Unicode branch. At 0x5c56bbf
the scanner calls 0x5c567c0. Both reserve calls reach 0x5c57df0.
[check.py](check.py) follows the actual symbol at each transfer and
checks all three fee bodies against the earlier relocatable bytes.

| Start | Exclusive end | Inferred role | Raw equal | Fixed equal | Fields |
|---|---|---|---:|---:|---:|
| 0x5246190 | 0x52464dd | BTreeMap drop | 821 | 821 | 6 |
| 0x5c56b60 | 0x5c56dcb | parse_str | 573 | 559 | 15 |
| 0x5c55f50 | 0x5c5610a | parse_escape for SliceRead | 409 | 394 | 12 |
| 0x5c567c0 | 0x5c56919 | skip_to_escape | 326 | 317 | 7 |
| 0x5c57df0 | 0x5c57e7e | reserve | 132 | 130 | 3 |

## Inference and controls

[build.sh](build.sh) retains the raw reader's function pointer as a
second caller. It specializes the generic escape routine through a
non-inlined SliceRead wrapper in a disposable copy of the licensed
serde_json 1.0.152 source. The generic implementation is inlined into
the wrapper. This keeps the validation flag variable. Without the
second caller LLVM eliminates the flag and the two bodies measure
614 and 440 bytes. The experiment establishes a sufficient build
context. The original crate partition and inlining annotations
remain unknown.

The cleanup at 0x525c120 calls 0x5246190 at 0x525c1a1. Ten codegen
units for the fees binary preserve all three registered bodies and
the key scanner while also matching the tree destructor. With six
units, instructions at offsets 67 and 500 load zero before moving
the pointer into rdi. The target moves the pointer first. This
accounts for 14 fixed differences. The 16-byte exception table
at 0x39b454 matches exactly with ten units, including two call sites.

Two runs reproduce 2,261/2,393 raw bytes and all 2,221 fixed bytes
with 86 equal frame rows. The comparison masks four bytes at each
object PC32, PLT32 and GOTPCREL operand with addend -4 and validates
the referenced destination. The [output](offline.log) retains the
table, fields, body hashes and exception evidence. Every one-byte
XOR and both length changes must fail. Seven panic records agree on
file suffix, line and column. The compiled and target path lengths
differ. Direct error, Unicode, slow-path and allocator calls are bound
by role and address only. The final link and transitive
dependency identity remain open. The comparison does not establish
the original number of codegen units.

## Reproduce

Use rustc 1.95.0. Start with the fresh27-control dependency build from
[the parent experiment](../RE-005-i3912-registration-parent/) and the
two work/new27-{a,b} dependency trees from the fee reader.

```sh
p=research/work-items/RE-005-i3912-vote-fee-strings
for i in a b; do bash "$p/build.sh" work/ptree27-$i work/fresh27-control work/new27-$i; done
python3 -B "$p/check.py" work/ptree27-{a,b} >work/replay27s.log
diff -u "$p/offline.log" work/replay27s.log
objdump -d -Mintel --start-address=0x52690aa --stop-address=0x52690b0 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5c56b60 --stop-address=0x5c56dcb artifacts/node/115/hl-node
```

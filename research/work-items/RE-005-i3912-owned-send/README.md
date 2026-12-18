# RE-005 #3912 · SendToEvmWithData in the owned MessagePack writer

Component `action-wire`, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree fd44fbf7cf plus the adjacent owned-gov and tagged-order-arms
packets for the driver and ELF reader. Static analysis only. Which source
forms reproduce both the address encoding argument and the nested data writer?

## Observations

ELF VAs, exclusive ends. FDE 0xec1108 covers 0x44cac50..0x44cb10e in .text.
The block at 0x36b4749 in 0x36b3f80 advances the payload by eight, supplies
Action, SendToEvmWithData, type and sendToEvmWithData, then calls the arm
at 0x36b47ae. At 0x44cac6b the byte at writer +0x1b selects the twelve-entry
map (1 gives 0x8c) or array (0 gives 0x9c), including the tag.
At 0x44caf1a the load from payload +0xb4 puts a dword into edx for the
call at 0x44caf27. The following call gets the dword at +0xb0. Gas and
nonce are qwords at +0xa0 and +0xa8. The instruction at 0x44caf76 passes
the address at +0x60 to 0x44f6e80 via the call at 0x44caf80.

The data writer's FDE 0xec6220 spans 0x44f6e80..0x44f6f3e. It tests
the same flag, emits 0xa4 and the four bytes of data in map mode, and
has separate reserve paths for zero space and at most three remaining
bytes after the marker. At 0x44f6ec1 it loads the address 0x7db279 of
Unvalidated, sets length 11, then tail jumps at 0x44f6ed5 to 0x41a1c10.
census.json retains caller bytes, literal VAs, object hashes, differing
offsets, all relocation operands, CFI and the data writer object bytes.

## Reconstruction and controls

The MIT probe uses the repository Action, an owned Vec writer and a
private build copy of node115-alt-trading-action-serialize. The original
derived AddressEncoding build at 15 codegen units gives a same-length
arm but passes a pointer (49 8d) instead of loading the value (41 8b).
Inlining the unit-variant serializer in encoding.rs removes both errors
at offsets 714 and 715. That version reproduces the outer object exactly
but its data writer is only 174 bytes. The selected 17-unit build models
data as Unvalidated<EvmBytes> and inlines EvmBytes serialization. These
are source hypotheses. The extra field users in owned-gov keep generic
instantiations reachable. The original compiler partition is unknown.

Both builds agree on the complete census. One registered arm, 1105/1214
raw bytes and 1098/1098 outside 29 four-byte PC32 or PLT32 operands with
addend -4. Zero raw-identical, one relocation-qualified, zero unmatched
in this selection. Each unmasked byte flip and a short extent fail.
Changing each displacement survives masking but changes its resolved
destination. The comparator also checks literals and callee symbols.
All ten direct helpers match outside object relocation fields in both
object and linked form. The 190-byte data writer matches 174 bytes raw
and all 174 outside four relocations. All eleven CIE and FDE instruction
sequences agree after excluding CIE distance and initial PC. No LSDA or
vtable dispatch observed in these bodies. No helper credit requested.

## Reproduce

Run from repository root on Linux x86-64 with rustc and Cargo 1.95.0,
GNU nm 2.42, Python 3.12.3 and pyelftools 0.33. The adjacent owned-gov
build supplies locked offline dependencies. Use fresh paths or reuse
the two corresponding dependency builds. No ELF is executed.

```sh
p=research/work-items/RE-005-i3912-owned-send
g=research/work-items/RE-005-i3912-owned-gov
for i in a b; do
    bash "$g/build.sh" work/gov9$i
    bash "$p/build.sh" work/send9$i work/gov9$i
done
python3 -B "$p/census.py" --builds work/send9a work/send9b
python3 -B "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d --start-address=0x44f6e80 --stop-address=0x44f6f3e artifacts/node/115/hl-node
python3 tools/byte_window_overlaps.py
```

Use --write on the two-build check to regenerate census.json and bodies.bin.
Register with `python3 -B "$p/register.py"` followed by `make catalogue`.
Build summaries and checks are in offline.log.

## Limits

Of 46 second-level operands, calls to 0x3d51450 lead to 926 compiled
versus 901 target bytes, and GOT slot 0x64e4d08 reaches 0x2eabb50
(558 versus 398). A source location differs. The newtype callee at
0x41a1c10 agrees in size (457 bytes) only. Next compare that callee and
its byte encoding branches. Transitive placement, data identity, complete
behavior and the action-wire denominator remain open. No gate change.

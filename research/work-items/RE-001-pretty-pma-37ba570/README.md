# RE-001 #3906 — Does the pma pretty writer at 0x37ba570 accept an integer by value?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 435cc5d468e809f5cc93ce1e7887c746b8ec16b3. Foundation allocation,
vendored-crates dependency. One complete serde_json field-writer comparison.
The adjoining record serializer and its first-party owner are outside this
claim. No gate change.

## Reproduce

At repository root on Linux x86-64 with rustc 1.95.0 (LLVM 22.1.2),
Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33, use new output names

```sh
p=research/work-items/RE-001-pretty-pma-37ba570
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" pma-a
bash "$p/build.sh" pma-b
python3 -B "$p/census.py" work/pma-{a,b}
objdump -d -Mintel --start-address=0x36997ed --stop-address=0x36997fe artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x37ba570 --stop-address=0x37ba631 artifacts/node/115/hl-node
```

build.sh compiles only. It uses locked offline dependencies from
RE-001-node115-foundation-smallmap-content-wave5, then separately compiles
vendored itoa 1.0.11 for the formatter as in RE-002-node115-json-vec-integers-link.
The probe uses the allocator ABI of RE-001-node115-l1map-sampler. The
comparison adapts RE-001-epoch-pretty-3be6b90 and uses the FDE, relocation
and CFI routines of RE-001-node115-l1map-formatted-entries. See offline.log
for tool and input hashes. For regeneration only, append --write to the
census command, run `python3 -B "$p/register.py"` for the vendored-crates
shard, stage the packet and run `make catalogue`.

## Evidence

All addresses are ELF VAs with exclusive ends. In [0x3699620,0x3699a8e),
the bytes at 0x36997ed are `48 8b b3 28 01 00 00` (load rsi from rbx+0x128).
At 0x36997f9 `e8 72 0d 12 00` calls [0x37ba570,0x37ba631). The earlier
RE-010-p15-bookflags-abci-copy candidate loads an address with 8d at
offset 462. census.py checks both inputs. The new specialization accepts
the value in rsi. It preserves it across the call to 0x4713ba0 with
the three bytes pma at 0x79c5d0. The capacity check branches to the
reserve call at 0x37ba626 for zero or one byte remaining. At 0x37ba5b6
the word 0x203a appends colon and space. At 0x37ba5ca the signed value
goes to 0x41d5380. On return the writer sets the byte at formatter
container offset 0x20. The non-map branch constructs an error via
0x64e0b08 → 0x5c54800. A changed compound tag after the key call takes
the unreachable panic path through 0x64df730.

## Implementation and comparison

pma.rs instantiates SerializeStruct::serialize_field with one literal key
and an i64. In a disposable copy of serde_json 1.0.154, build.sh keeps
serialize_key and write_i64 out of line and inlines invalid_raw_value.
These are code generation hypotheses. No upstream files are changed.
Use one driver codegen unit, optimization level 3, checked overflow and
LLVM inline threshold 225. Without the third hint the control is 170
bytes and calls the error helper out of line. Both clean builds produced
identical object files for each variant.

The full 193-byte function has 164 raw equal bytes and 161/161 outside
eight actual four-byte PC32, PLT32 or GOTPCREL fields with addend -4.
bodies.bin retains the unplaced function. census.json preserves the raw
target, control, decoded references, object symbols and both frame records.
Each target operand must reach the recorded destination. Each single-byte
bit flip, shifted start by one in either direction and short or long
extent fails. CFI agrees, with no LSDA and no vtable operand.

## Results and limitations

The same object also reproduces [0x41d5380,0x41d555a), 439/474 raw,
438/438 outside nine fields. It references the same reserve function
and a 200-byte decimal-pair table matching 0x7c9625 at all three uses.
CFI agrees and there is no LSDA. This helper already has a window and
receives no additional credit. Panic location coordinates agree at
serde_json 664:42 and itoa 224:1, with different build path prefixes.
The key helper is 1032 versus 520 bytes and reserve is 127 versus 142.
Error implementation, panic, allocator and transitive placement remain
open. The earlier caller remains partial. Next test whether the same
inlining choices let that full caller pass the value without a wrapper.

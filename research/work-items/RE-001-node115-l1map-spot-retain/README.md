# RE-001 #3906 · L1Map retention of spot rows

Foundation and one rust-alloc dependency. Linux x86-64 node #115
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference f838551c8e. This follows the [spot caller](../RE-007-risk-spot-prune/)
and [tree extraction step](../RE-001-tree-prune-38777b0/).

## Evidence

Addresses are ELF VAs with exclusive ends. The checker decodes the
caller [0x3914f90, 0x391525a) from its FDE start and checks the call
at 0x391501b. The callee at 0x3ce9c80 dispatches on the first word.
The compact arm calls 0x454f6f0 at 0x3ce9d0f. The initial scan at
0x454f73b and 0x454f73e ORs two words. After the first rejection,
0x454f7a8 and 0x454f7ac read +8 and +16 of each 32-byte ring row.
A zero OR skips that row. The loop accounts for wraparound and
compacts the survivors in order. The check at 0x454f7c0 leads to
the assertion at 0x454f854. The object assertion bytes, path pointer
relocation and Location match the target string at 0x457ee0 and
Location at 0x648f380 (alloc vec_deque/mod.rs line 971 column 9).

The tree arm repeatedly calls 0x38777b0 at 0x3ce9ea6 until the tag
at rsp+0x70 is zero. Both arms check the post-filter length against
32, at 0x3ce9d1e and 0x3ce9ebc. If the representation is still a tree
and length is below 32, calls at 0x3ce9db8 and 0x3ce9f4a collect rows
through 0x3dbe740. The cleanup loops use 0x3905a40 at 0x3ce9e06 and
0x3ce9fd6. The landing pad installs the replacement before resuming.

## Implementation and comparison

[spot.rs](spot.rs) extends the repository L1Map in an isolated build.
A u64 key and three u64 words model observed storage. The labels and
business types remain inferences. The compact and tree paths retain
a row exactly when one of the first two value words is nonzero.
Moving the conversion into a separate method gave both conversion
paths. An initial inline exploration gave 696 bytes and one collector
call. No original source organization is inferred from the compiler choice.

| New FDE | Raw equal | Fields | Equal outside fields |
|---|---:|---:|---:|
| [0x3ce9c80, 0x3cea025) | 908/933 | 7 | 905/905 |
| [0x454f6f0, 0x454f86d) rust-alloc | 369/381 | 3 | 369/369 |

Each matches only one FDE after excluding the checked four-byte fields.
[census.json](census.json) stores raw target bytes, source offsets in
[bodies.bin](bodies.bin), symbol bindings, FDEs, placement and controls.
The outer fields are PLT32. The ring uses two PC32 references and one
GOTPCREL panic call. All addends are -4. Placement restores all bytes.
The checker resolves the panic, path, allocator, personality and unwind
slots. No vtable reference occurs in either body. CIEs match after
placement. Each object FDE has four extra trailing DW_CFA_nop bytes
and a corresponding length change. The outer 32-byte LSDA matches,
and the ring has no LSDA.

Two clean builds agree. The checker rejects truncation, extension,
a one-byte shift, a flipped bit at every byte and wrong symbols, kinds
and addends. A control using the last word instead of the middle one
changes ring offsets 42, 81 and 187 and tree offset 124. It leaves
the outer text unchanged, so the predicate requires helper evidence.
Rust tests exercise a wrapped ring, high-bit words, third-word-only
rows and remaining lengths 0, 1, 31, 32 and 33.

## Reproduce

Run at repository root with Python 3, pyelftools, Capstone 5 and
rustc +1.95.0 on Linux x86-64. The checker stages spot.rs as entry.rs,
the base map and the allocator module from RE-001-node115-oracle-row-cleanup.
It runs `rustc +1.95.0 --edition=2024 --target=x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=yes --crate-name=entry entry.rs --crate-type=cdylib -Clto=thin -Ccodegen-units=16 -Csave-temps -Clinker=true -o libentry.so`
and reads the saved post-ThinLTO objects. The negative build adds
`--cfg tail`. Only independently built tests execute. The initial
archive and registration used census.py --save and register.py --write.

```sh
p=research/work-items/RE-001-node115-l1map-spot-retain
python3 -Bu "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/register.py"
python3 tools/byte_window_overlaps.py
for pair in '3914f90 391525a' '3ce9c80 3cea025' '454f6f0 454f86d'; do
  set -- $pair
  objdump -d -Mintel --start-address=0x$1 --stop-address=0x$2 artifacts/node/115/hl-node
done
```

## Remaining gaps

The existing 448-byte extraction step and 705-byte collector also
match after placement in this build. The collector has six possible
matches outside fields and the two outer calls select 0x3dbe740.
No extra credit for these helpers or their twins. The 938-byte dying_next
has 769 unequal non-field positions in this build. Next compare its
branch layout with the registered 0x3905a40 build. Deeper callees,
final link layout, runtime behavior and component identity remain open.
No gate change.

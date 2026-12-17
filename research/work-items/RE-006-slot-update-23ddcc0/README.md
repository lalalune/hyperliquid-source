# RE-006 #3915 guarded order slot update at 0x23ddcc0

Orderbook, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference main `73554a0fc5`. The mapped inventory labels this FDE only
as a bracketed residual. Which lookups and guards control the write?

## Evidence

ELF VAs. FDE 0xd07bb4 covers [0x23ddcc0, 0x23ddd8d). The direct call at
0x2c24433 in the 0x2c22790 FDE supplies r13, [rsp+0x60] and r15 as the
object, key and new value. [slot.rs](slot.rs) models the accessed prefix.
The order ID and occupancy interpretations follow the same key table and
order slab offsets as the [registered lookup](../RE-006-node115-orderbook-fde-rebuild/lib_pie.rs)
at 0x2c2de60.

* +0xe reads the table length. Empty returns immediately. A singleton
  compares its key at entry +8 directly, skipping the hashed path.
* Otherwise +0x45..+0x65 multiplies the key modulo 2^64 by
  0xf1357aea2e62a9c5, rotates left 20 and calls the shared lookup.
  A miss returns. On a hit, an index at or above the bucket count
  takes the bounds panic at +0xc7.
* The value at entry +16 (stride 24) indexes a second vector. Both
  lookup paths check it against [rdi+0x90]. Here an out-of-range value
  simply returns. +0x92 reads the pointer at +0x88 and scales by 272.
  Dword tag 2 suppresses the write. Otherwise +0xa9 stores the entire
  incoming third word at slot +0xe8. The business meaning of that field
  remains unknown. No conversion or arithmetic on the new value appears.

## Implementation and comparison

One complete FDE, 54 reachable instructions. Earlier inline lookup
attempts produced 175 or 179 bytes. Separating the index lookup and
checked entry access produced 205 bytes. Two clean builds gave identical
object text, relocation records and frame data. [windows.json](windows.json)
has the raw object, hashes and offsets. 194/205 equal before relocation.
[bodies.bin](bodies.bin) is the placed object, 205/205 equal, no masks.
Selected denominator 1 raw equal, 0 normalized-only, 0 unmatched.

The comparator derives operands from a separate registered order lookup
before comparing the update. All are rel32 S+A-P with A = -4.

| Field | Object kind | Independent binding |
| --- | --- | --- |
| +0x66 | PLT32 | 0x2c2de60+0x9f calls registered 0x26f5c10 |
| +0xbd | PC32 | 0x2c2de60+0x1ea references 0x644ac08, a Location with a RELATIVE path pointer to indexmap/src/map.rs, line 762 column 26 |
| +0xc9 | GOTPCREL | 0x2c2de60+0x1f7 reaches registered panic_bounds_check at 0x1680cbf via unique GOT slot 0x64df620 |

The PC32 mapping replaces the local Rust source location with the
observed vendor location. No identity of those data records is claimed.
The local find function preserves the call boundary only. Tests inject
hits and misses. Neither the shared helper nor the panic function gets
extra credit. CIE and FDE bytes compare except the FDE CIE-reference
and initial PC fields, resolved separately. No LSDA or vtable edge was
observed. The caller and linked ELF layout remain open. No gate change.

## Reproduce

Python 3.10+, Capstone 5.0.7, pyelftools 0.33, Linux x86-64. The
verifier runs `rustc +1.95.0 --edition=2021 -O -Clto=thin -Ccodegen-units=16 -Crelocation-model=pie -Coverflow-checks=yes --emit=obj --out-dir <temporary-directory> slot.rs`
twice from this directory. Standard library only. The only code executed
for fixtures is the independent Rust test harness.

```sh
p=research/work-items/RE-006-slot-update-23ddcc0
python3 -B "$p/verify.py"
rustc +1.95.0 --edition=2021 --test "$p/slot.rs" -o work/slot-tests
work/slot-tests --test-threads=1
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) retains results including a truncated extent,
three shifted targets and flips in the out-of-range branch, tag and
destination. The Rust cases exercise both index bounds, empty and
singleton paths, misses and full-width replacement. The static comparison
supplies the target evidence. Use `--write` to reproduce the stored files.
At b05d9547d5 the orderbook shard already includes 0x23ddcc0 in
[the original-size packet](../RE-006-i3915-orderbook-orig-size/README.md).
This supplemental comparison checks the registration and independently
places the three operands. No additional bytes claimed.
Next trace the definition of r15 at the caller.

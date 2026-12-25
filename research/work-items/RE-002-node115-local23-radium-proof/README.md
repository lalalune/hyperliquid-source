# RE-002 #3929 | radium access at the node #115 precompile bitmap

Component foundation, dependency vendored-crates. Non-UI evidence only.
Revision `ab5ab1cd752a69267468105365b65860bedcd530`.
Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

The compact projection uses **unlocked 64-bit read-modify-writes** for
both partial-word clears and the indexed set. This distinguishes the
Cell-backed access path from the tested atomic specialization even with
Relaxed ordering. It leaves the crate-wide atomic feature unresolved.
In particular, enabling that feature changes the code for BitSafeUsize
while leaving plain usize compatible.

The earlier RE-002-node115-dep-vendored-crates-bitvec-proof compared
constructor locations. RE-021-precompile-refresh-115 identified the key
filter and projection. This packet tests storage specialization across
the constructor **output** and the later single-bit write.

## Linked evidence

Virtual addresses precede load bias. At 0x2668a75 the caller supplies
rsi = r15+0x3f0 and rdi = r15+0x2b8. The indirect call at 0x2668a83
uses RELATIVE slot 0x64e5ff0 for 0x5bdf610. The verifier reads the
signed PC-relative start and range at FDE 0xfd9b2c using the established
encoding for CIE 0xca6ed8. The 711-byte interval ends at 0x5bdf8d7.

The constructor call at 0x5bdf6e8 returns through rsp+0x18. With offsets
relative to this record, the consumer reads the following fields.

| Path | Pointer and mask or count | Action |
| --- | --- | --- |
| First word nonzero, optional head | +16, +24 | If pointer present, complement mask then AND at 0x5bdf71a |
| Same region, body | +0, +8 | Nonzero count selects memset(pointer, 0, count << 3) through 0x64df750 |
| Same region, optional tail | +40, +48 | Non-null pointer branches to 0x5bdf83f |
| First word zero, single element | +8, +16 | Loads at 0x5bdf835 join tail at 0x5bdf83f, complement then AND at 0x5bdf842 |

For example, the constructor at 0x5bdf310 writes rsi at +8, rdx at +16
and zero at +0 on its normal return path. The two AND sites represent
alternative paths as well as the two possible edges of a region.
After the prior key and bound checks, 0x5bdf816 adds the head to the
index. The quotient by 64 selects an eight-byte word, and the low six
shift bits select its Lsb0 mask for the OR at 0x5bdf829. The log gives
raw instruction ranges and the resolved memset import.

The existing ThinLTO label WarmAddresses::set_precompile_addresses is
an inference. Both hashes in the vendored-crates window are checked against
the actual bodies. Comparing all 711 bytes without masking gives 39
differences in ten displacement fields, with the final high byte equal.
No mutation site differs. This comparison does not resolve every relocation.

## Source test and limits

`src/node115-db/vendor/radium-0.7.0/Cargo.toml` identifies MIT source in
the independent tree. Its local consumer bitvec-1.1.1 declares radium
0.7. In bitvec src/slice/api.rs fill(false) uses partial-element
store_value (src/domain.rs), which clears governed bits and sets the
masked zero. The set path reaches frozen_write_bit in src/ptr/single.rs.
Both use src/access.rs operations through BitStore::Access. In src/store.rs
usize uses Cell and BitSafeUsize uses BitSafe::Rad. The latter selects
radium::types::RadiumUsize with atomic enabled and Cell otherwise.
Radium src/lib.rs forwards atomic fetch_and/or to the primitive and uses
get/replace for Cell. Its build.rs selects all five atomic widths on this
target. The verifier supplies those cfgs directly.

The independent probe compiles fill(false) followed by set(index,true).
Each build compares all memory AND/OR instructions by operation, width,
LOCK prefix and index scale, ignoring register allocation and instruction
order. Offsets in probe rows are symbol-relative. Plain usize and Cell
have identical 446-byte unlinked bodies in each build. BitSafeUsize
matches the 449-byte AtomicUsize body with atomic enabled and the 446-byte
plain body with it disabled. The 436-byte u32 control uses four-byte
writes. Flipping bit 6 of the target SIB at 0x5bdf82c in memory preserves
the qword OR but changes scale eight to four and fails the comparison
independently of hashing.

This constrains generated access behavior only. Other implementations
can emit these instructions. Neither radium ownership nor its version,
exact storage type, private feature graph or compiler flags follow.
The prior bitvec location mismatches still apply to 1.1.1. No new
coverage or acceptance credit.

## Offline replay

From the repository root with the prior linked-code.bin available.
Tested on macOS arm64 with Capstone 5.0.7, pyelftools 0.33 and installed
rustc +1.95.0 targeting x86_64-unknown-linux-gnu, -O and checked overflow.
The verifier builds local rlibs and relocatable probes serially under
work. No linking of executables, target execution or network access.

```sh
D=research/work-items/RE-002-node115-local23-radium-proof
python3 -B "$D/verify.py" >work/recheck
diff -u "$D/offline.log" work/recheck
(cd "$D" && shasum -a 256 -c MANIFEST.sha256)
```

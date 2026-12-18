# RE-001 #3906 · Tree and iterator cleanup on normal and unwind paths

Foundation allocation, rust-core dependency. Static Linux x86-64 node #115
artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline c63211e846. Does the outer iterator advance through the
same records on success and after a failed drop? No gate requested.

## Reproduce

From the checkout root on Linux x86-64 with rustc 1.95.0, binutils and
pyelftools as in offline.log, use fresh work directories and run

```sh
p=research/work-items/RE-001-tree-cleanup-3937f60
bash "$p/build.sh" first
bash "$p/build.sh" second
rustc +1.95.0 -Vv
cargo +1.95.0 -V
c++filt --version | head -1
python3 -c 'import elftools,sys; print(sys.version.split()[0], elftools.__version__)'
sha256sum src/node115-base/src/l1_map.rs research/work-items/RE-001-node115-l1map-sampler/jem.rs research/work-items/RE-001-node115-fam-a-type-drop-glue/harness/Cargo.{toml,lock} src/node115-l1-block-number-precompile/vendor/bytes-1.11.1/src/bytes.rs
python3 -B "$p/census.py" work/first work/second
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

build.sh builds the existing locked bytes 1.11.1 dependency offline and
invokes rustc directly with two codegen units and ThinLTO for each probe.
The linker is true. No target or probe executable runs. Add --write to
save unmodified post-ThinLTO sections and comparison records.
On a base without these windows run `python3 -B "$p/register.py"` then
`make catalogue`. The comparator uses the ELF readers of
RE-001-map-evm-state-378eb40.

## Evidence

All coordinates are ELF VAs with exclusive ends. All four FDEs have
separate Rust symbols. Object relocation offsets and target destinations,
full raw target bodies, caller setup bytes, CFI and LSDA are in census.json.

| Extent | Role inferred from the Rust build | Raw equal | Equal outside fields |
| --- | --- | ---: | ---: |
| 0x3937f60..0x3938066 | tree of 152-byte records | 230/262 | 230/230 |
| 0x38f3bc0..0x38f3c64 | guard for this same tree | 142/164 | 140/140 |
| 0x393e8e0..0x393e95a | iterator over 48-byte records | 98/122 | 98/98 |
| 0x3b64f40..0x3b64ff5 | pair of trees | 161/181 | 161/161 |

### Tree pair

The callers at 0x39fa4c0 and 0x3a3e650 each pass r12 and r15 from
separate landing pads. The first tree drains through 0x39094e0. Both
the tail jump at 0x3b64fd3 and the unwind call at 0x3b64fe2 pass
the second tree at +24 to 0x3930d60. set.rs uses unit values with
20-byte and four-byte keys. This reproduces the whole loop and
both helpers (938 and 730 bytes) outside their relocations. Moving
the second tree to +32 preserves length but changes offsets 134
and 158. The key types and membership semantics remain unknown.

### Tree and guard

0x4357650 passes +0x330 at both 0x4357748 and 0x435785f. The tree
drain sets up a walk at rsp+0x18 and passes it to 0x38f3bc0 on unwind
at 0x3938053. Both loops call 0x3912740 and index rows from node+8
with stride 152. At row+80 a null word skips a call through slot +32.
A non-null word supplies the table, with arguments &row[104], the word
at +88 and the word at +96. Both 0x3938007 and 0x38f3c38 encode ff5020.
The nested field at +16 goes to 0x38f25f0 even when the indirect call
unwinds.

account.rs models this as optional bytes::Bytes and an optional tree
of 32-byte keys and values. In the locked bytes.rs, Vtable.drop is
the fifth function pointer and takes the data cell, pointer and length.
This fits the dispatch but leaves the dynamic implementation unresolved.
Storage and Info model layout and destruction order only. Moving the
buffer eight bytes while preserving the stride changes four unmasked
bytes per root as shown in offline.log. The 938-byte walk and 865-byte
optional tree helper match outside their own relocations. Both roots
use the same two helpers. The parent references the exact guard section
compared here. It is counted once.

### Epoch iterator

Within the FDE
0x3ddb0e0..0x3ddb392, calls at 0x3ddb32e, 0x3ddb34a and 0x3ddb37f pass
rsp+0xb0, rsp+0x60 and r14 to 0x393e8e0. The call at 0x3ddb35f passes
rsp+0x60 directly to 0x38f2e30. census.json checks these arguments and
records the full target root, source offset, fields, helper hashes and unwind data.

At 0x393e8e0..0x393e95a the walk at 0x3906900 produces a pointer and
index. A null pointer exits. Otherwise 0x393e915..0x393e920 computes
base + 48 times index, without a header displacement. The element call
at 0x393e920 goes to 0x38f6d60. The exception path passes the iterator
to 0x38f2e30, then resumes unwinding. The guard repeats the same three
calls in its 97 bytes and has no second guard call.

### Epoch model and controls

state.rs uses standard BTreeMap IntoIter drop glue and the repository
L1Map. The layout hypothesis follows EpochState in RE-008-alt-bridge-records.
The names, key meaning, 12-byte time representation and validator field
semantics remain inferences. With eight bytes of time storage, Epoch
shrinks to 40 bytes and the destructor uses a displacement of 0x60 and
a stride of 40. It fails the extent check at 123 versus 122 bytes.

The iterator is equal outside six
four-byte PLT32 and GOTPCREL fields with addend -4. Each destination is
checked, including the resume import. Root CFI matches outside placement
fields and the LSDA is identical. The comparison rejects a flipped bit
at each position, a one-byte shift and both length errors.

The 938-byte walk and 97-byte guard match outside their relocations.
The walk's PC32 references give navigate.rs at 600:48 and 198:39.
The epoch destructor in this build is 571 bytes versus 1,277. The
comparator separately checks the archived 1,277-byte EpochState body
from RE-008-alt-bridge-records and resolves all 13 target operands. These
include two calls to 0x3909890 and three to 0x452bde0. No extra helper credit
is added. Neither the archived match nor the shorter build proves that
all four bodies were reconstructed together.

## Results and limits

Two clean builds agree. Four relocation-qualified roots, 631/729 bytes
raw equal and 629/629 outside 25 PLT32 or GOTPCREL fields, zero
raw-identical and zero unmatched in this selection. All four pass
the corruption, destination and unwind checks. Helper PC32 locations
are checked separately. Helper unwind records, nested calls, actual
vtable data, linked placement and allocator, panic and resume
implementations remain open. Next isolate the inlining of the 104-byte
validator rows to reproduce the full epoch helper in this build.

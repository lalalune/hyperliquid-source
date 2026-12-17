# RE-002 #3929 · std hashbrown clone on node #115

Foundation, rust-std. Can a published sysroot reproduce the uncatalogued
clone at ELF VA 0x3ec4290, including its panic and allocation bindings?
Static Linux x86-64 analysis of artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Catalogue snapshot b2e0fbe83da214435193396931804cbf71e77480.

## Observations

One candidate for coordinator registration is [0x3ec4290,0x3ec43cf),
319 bytes, linked.hex offset 0. The entry is absent from the snapshot.
The indexed .eh_frame record at 0xe6da1c independently decodes to this
range. Following direct branches and fallthrough from entry reaches 89
instructions including two terminal error calls. Direct calls at
0x387995c, 0x38be4b4 and 0x38be84c decode on caller instruction boundaries.

probe.rs derives Clone on a wrapper with one u64 and a std map. The
compiler object agrees on 287 bytes. The other 32 are exactly eight
four-byte relocations. verify.py evaluates S + A - P with A = -4 and
the GOT slot as S for GOTPCREL. No mask remains. All 319 linked bytes
agree. offline.log records both hashes, the field map and helper IDs.
The saved hex comes from the relocated compiler object.

* Three PC32 operands address the overflow message, Location and empty
  control group. The ThinLTO hashbrown object supplies the message,
  Location and nested filename relocation. The probe supplies the
  16-byte all-FF group. Data placements are target-selected and
  payload-checked. Repeated constants need not identify unique objects.
* Four GOT slots have unique RELATIVE bindings within .got to catalogue
  bodies for panic_fmt, _rjem_malloc, _rjem_mallocx and handle_alloc_error.
  The verifier checks catalogue qualifications and target body digests.
  It relies on those existing helper identifications. The fifth slot
  0x64df508 is GLOB_DAT for memcpy, called twice. Runtime resolution of
  that import remains open.

## Dependency evidence

RE-002-build-provenance records rustc 1.95.0 and the std_dep path at
file offset 0x43acee. Its pointer is a RELATIVE relocation at 0x641cc98
with length 42 and line 37 column 40. The published rust-src library
lock pins hashbrown 0.16.1 with the same registry checksum recorded by
RE-002-node115-vendor-inventory. std requests rustc-dep-of-std with
defaults disabled. The inventory also lists application vendor paths for
0.15.2 and 0.16.1. These coordinates alone cannot distinguish code.

The verifier searches .text for RIP-relative LEA into RDX targeting
that Location. All 72 sites land in distinct FDEs and reproduce the
25-byte panic tail from hashbrown Fallibility::capacity_overflow after
three bindings. Log rows give owner, tail VA and snapshot window ID
or dash. At these starts 40 windows carry vendored-crates labels, seven
rust-std and 25 have no window. For example 0x1434c70 lists 0.12.3
and 0.15.5 yet its panic at 0x1435347 uses the std Location. Treat
those labels as comparison inputs. The tails support sysroot provenance
for this path only. No additional whole-body credit follows. Catalogue
IDs and counts can change after integration.

## Inference and limits

The nonempty path computes a 16-aligned data extent for 20 bytes per
bucket, adds bucket count plus 16 control bytes, checks overflow and
copies control and bucket regions separately. The word at input +32
is preserved. A standalone map with an eight-byte hasher state gave
324 bytes with the same allocator model and ThinLTO at -O, 332 at
opt-level 2. Moving state into a derived wrapper reproduced the store
order. The model uses unit hasher and values for clone only. Original
types, local forks elsewhere, exact application flags and dependency
graph remain unknown. The allocator declarations model the observed ABI.
No final executable was linked or run. Next inspect the three callers
for independent evidence of the extra word's role.

## Replay

Use Python 3.12.3, Capstone 5.0.7, pyelftools 0.32, Rust 1.95.0
59807616e1fa2540724bfbac14d7976d7e4a3860 with rust-src and x86_64-unknown-linux-gnu
rust-std, LLVM 22.1.2 and the indexed FDE TSV. The script retains
ThinLTO objects in temporary work storage via -Csave-temps and a
no-op linker. It rejects an inverted JO and a malloc displacement
redirected to mallocx using the same full-body comparison.

```sh
p=research/work-items/RE-002-node115-dep-rust-std-hashbrown-proof
make doctor
make verify
python3 "$p/verify.py" >work/hashbrown-replay.log
diff -u "$p/offline.log" work/hashbrown-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

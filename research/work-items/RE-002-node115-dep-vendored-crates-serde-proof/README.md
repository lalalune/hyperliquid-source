# RE-002 #3929 · Serde adjacent-tag field dispatch in node #115

Linux x86-64, ELF virtual addresses, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested on base `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
Can the two unresolved Wave 13 visitors be linked from published Serde,
and which MessagePack calls use those bodies? This packet adds only this
report, the verifier, its offline log and the packet manifest.

## Observations

The [inventory](../RE-002-node115-vendor-inventory/inventory.json) and
[build provenance](../RE-002-build-provenance/provenance-115.json) have no
version in the serde directory name. The ELF contains the private de.rs
and ser.rs suffixes at file offsets 0x443cc3 and 0x43ad68.
The [Wave 13 lock](../RE-002-node115-rmp-serde-json-monomorph-census/harness/Cargo.lock)
pins crates.io serde and serde_core 1.0.229, rmp-serde 1.3.0, rmp 0.8.14,
serde_json 1.0.154 and tikv-jemallocator 0.6.0. Serde is MIT OR Apache-2.0,
archive SHA-256 `4148590afebada386688f18773da617792bf2ef03ffc1e4cbd2b1d45b023e0ba`.
These are probe inputs. The wave buckets the two rows under serde_core.
The [visitor implementation](../../../src/node-runtime/vendor/serde-1.0.229/src/private/de.rs#L997)
is in serde, implementing the serde_core trait.

| Existing Wave 13 start | Compiler equal | GNU ld equal | Caller instruction |
| --- | ---: | ---: | --- |
| 0x17fbcd0 | 93/101 | 101/101 | 0x1c46c6e |
| 0x1f9dd80 | 96/104 | 104/104 | 0x1c46d79 |

Both original section hashes reproduce. Each object carries two
R_X86_64_GOTPCREL bcmp relocations at +38 and +68 with addend -4.
Readelf independently identifies the unique bcmp@GLIBC_2.2.5 GLOB_DAT
at 0x64df9f8. GNU ld isolates the actual sections with ld -r, then links
them at the two registered starts with .got at that slot. No target
instruction is input to the linker. The full comparison has no masks.
Relinking at the memcmp slot fails both fields in both bodies. Flipping
one displacement bit in a copy of each target also fails full comparison.

Both bodies compare the input length against descriptor offsets 8 and 24
before calling bcmp on pointers at offsets 0 and 16 respectively. First
equality takes the zero branch. On the second comparison cmp eax,1 and
sbb al,0 convert equality to 1 and inequality to 2. Length misses default
to 2 after the first candidate fails. Both store this byte at output +1
and 9 at +0. Only the longer body also returns the output address in rax.
This fits Serde's Tag, Content, Other order and tag-first precedence.
The fresh dispatcher's +1103 relocation actually names serde_core
visit_borrowed_bytes. Its complete compiler bytes and relocations equal
serde's visit_bytes, so the node symbol spelling is ambiguous. The +1370
relocation names serde's visit_str directly.

## Caller prediction and residuals

For candidate discovery only, skip four bytes per compiler relocation
(2 per leaf, 31 per dispatcher). Search the indexed .text FDEs of each
size, checking actual .eh_frame CIE references, signed PC-relative starts
and ranges. Decode the selected bodies from entry and check direct branch
boundaries. The three lists each have exactly three literal matches.
Predict equal address rank across lists before checking either PLT32 call.
The other two ranks fail per call. This is a tested layout hypothesis,
with no claim about original link order or independent holdout data.

| any_inner | +1103 bytes destination | +1370 string destination | Equal before → predicted |
| --- | --- | --- | --- |
| 0x1c46820 | 0x17fbcd0 | 0x1f9dd80 | 1891 → 1898 / 1910 |
| 0x31f09f0 | 0x2f80200 | 0x39406e0 | 1891 → 1898 / 1910 |
| 0x4bae360 | 0x47d30d0 | 0x567c7c0 | 1891 → 1898 / 1910 |

The [four peer leaves](../RE-002-i3929-vendor-peer-relocations/) already
have full credit. Compare the [placed dispatchers](../RE-002-node115-rmp-inner-fields/)
and [middle cleanup image](../RE-002-node115-rmp-cleanup-link/) directly.
For each call compare S + A - P against the signed field and decode the
call destination separately. No dispatcher bytes are rewritten.
The six predictions account for 21 differing bytes of 57. Next resolve
+326, +444, +1495 and +1644 (map, sequence, newtype and sequence calls)
per dispatcher. The two leaf upgrades account for another 16 bytes.
No new extent, gate, complete dispatcher, unwind equivalence, runtime,
private serialization behavior, whole-crate pin or fork conclusion follows.

## Offline replay

From repository root with the FDE index present. Rust 1.95.0 release,
ThinLTO, optimization 3, overflow checks on, two jobs. Python 3.12.3,
pyelftools 0.32, Capstone 5.0.7 and GNU binutils 2.42.
The [log](offline.log) includes compiler and linked hex, ELF relocations,
negative controls and residual offsets. Initial objcopy section selection
lost the undefined bcmp symbol and direct whole-object linking failed on
unrelated hidden symbols. The partial link retains bcmp and its relocations.

```sh
set -eu
p=research/work-items/RE-002-node115-dep-vendored-crates-serde-proof
d=research/work-items/RE-002-node115-rmp-serde-json-monomorph-census
make doctor
make verify
CARGO_BUILD_JOBS=2 RUSTFLAGS='-C save-temps' CARGO_TARGET_DIR=$PWD/work/vbuild cargo +1.95.0 build --manifest-path $d/harness/Cargo.toml --release --target x86_64-unknown-linux-gnu --offline --locked
python3 "$p/verify.py" >work/serde-replay.log
diff -u "$p/offline.log" work/serde-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

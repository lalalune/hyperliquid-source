# RE-002 #3929 · BLAKE3 at the LtHash expansion boundary

Linux AMD64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static reconstruction in this packet only. Clean offline build on checkout
`6990db6907c5f0c2f17abdb2401d9f75268feab0`. Addresses are ELF VAs except
the seven raw vendor file offsets in [offline.txt](offline.txt).

## Evidence

Candidate for coordinator review, `node115-blake3-lthash-expand-36c6100`,
[0x36c6100, 0x36c628e), 398 bytes. No matching start found in the inspected
byte catalogue. This is a node caller of vendored-crates/blake3. Assign
ownership separately from upstream library code. No gate or registry change.

[expand.rs](expand.rs) independently models a consumed Vec of bytes and
a returned 2048-byte array. The FDE at 0x11efe74 agrees with the index.
Its pcrel start and size cover the complete compiled section. Both cleanup
entries at +0x155 and +0x15a and the four local branches land on decoded
instructions. The compiler's 32-byte exception table including alignment
also matches 0x2bafd8, outside the claimed count.

The [prior LtHash report](../RE-009-node115-lthash-homomorphic-and-hardfork-version/README.md)
identifies the expansion but gives the wrong fill destination. At 0x36c6219
the RIP operand selects 0x64e1978. Its RELATIVE addend is 0x1609f60
(OutputReader::fill, 402 bytes). 0x1609e70 is fill_one_block. Also the
direct call at 0x36c61fd targets Hasher::final_output at 0x160ab60.
The public finalize_xof wrapper is consistent with inlining here. The caller
stores a zero reader position at rsp+0x78 and passes 0x800 in edx.
The IV, detect and update calls agree with unkeyed expansion. Both normal
and unwind cleanup use the same sized deallocation slot with zero flags.

The verifier checks [Rust link](../RE-002-node115-blake3-rust-link/)
and [update link](../RE-002-node115-blake3-update-link/) body bytes and
record hashes for those five BLAKE3 destinations against this ELF. It uses
the catalogue's exact 165-byte _rjem_sdallocx hash (node115-native-w3-tls-0320).
The 354/398 initial match becomes 398/398 with no masks after applying
seven GOTPCREL, two PC32 and two PLT32 fields as S+A-P. The log lists
section offset, ELF kind, symbol, signed addend, placement and local
destination. The IV comes from the compiled BLAKE3 object. Choosing
JUMP_SLOT for memcpy and memset failed comparison. Their GLOB_DAT
slots are required here. _Unwind_Resume uses a checked PLT jump.
A changed fill length and the earlier helper as a replacement relocation
addend are rejected. Earlier non-LTO code was 228 bytes. A ThinLTO
export with system free was 393 bytes. Neither qualified.

## Provenance and limits

The inventory and build-provenance records agree with seven z_vendor
paths and no version in the directory. No literal z_forks/blake3/ was
found. These observations cannot exclude a local edit. The public
BLAKE3 1.7.0 archive (CC0 option, SHA-256
`b17679a8d69b6d7fd9cd9801a536cec9fa5e5970b69f9d4747f70b39b031f5e7`)
suffices for this caller. The earlier native 1.8.5 assembly matches do
not uniquely pin the release. The probe uses eight checked archives from
the [sv1 lock](../RE-002-node115-thinlto-std-vendor-census/sv1/Cargo.lock),
default BLAKE3 features, Rust 1.95.0 (59807616e), optimization, overflow
checks and ThinLTO. This is a comparison configuration. The original
Cargo graph, private type names and exact build flags remain open.
The staticlib probe leaves jemalloc externs for linking. Only the caller's
text relocations are resolved here. No allocator implementation, runtime
binding, global unwind layout, other callers or whole-node equivalence
is claimed. A next check is whether neighboring releases produce this
same linked caller. No captured or probe binary was run.

## Offline replay

Python 3.12.3, pyelftools 0.32 and Capstone 5.0.7 on Linux x86-64.
From the repo root, stage the eight public crate archives once with
`python3 "$p/build.py" --fetch` after setting p below if absent.
The build itself uses Cargo offline with two jobs. Use a fresh
work/re002-blake3-expand directory for a clean build.

```sh
set -e
p=research/work-items/RE-002-node115-dep-vendored-crates-blake3-proof
python3 "$p/build.py"
python3 "$p/verify.py" > work/blake3-expand-check.txt
diff -u "$p/offline.txt" work/blake3-expand-check.txt
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

# RE-002 #3929 · Separate the fastrand build input from #115 runtime seed calls

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Repository revision `5cf3a2fdd3549e75e72e6eb04f23200f0abf33c7`.
Scope is limited to this packet in vendored-crates.

## Target caller binding

Two sites in the 5,239-byte FDE starting at 0x15d6fd0 consume a pair of
32-bit results. The new observation is their argument selection, relocation
and TLS destination. The existing linked Tokio callee is a reference.

| Call VA | Flag at FS:[r14+0x46] | Saved EAX, EDX | Store block |
|---|---:|---|---|
| 0x15d7435 | 1 | ebx, ebp | 0x15d74b1 |
| 0x15d7600 | 0 | ebp, r12d | 0x15d767d |

Both compute RDI as the pointer at rsp+0xa8 plus 0x200 plus
`((~tag & 1) << 5)`, with tag at rsp+0xa0. Both FF 15 instructions
resolve to 0x64e1768. The ELF R_X86_64_RELATIVE entry supplies the
image-relative addend 0x5cde590. On the initialized path each site reads
the old pair and replaces it in order at FS:[r14+0x3c] and FS:[r14+0x40],
setting the dword at +0x38 to one. A load of -0x1130 into r14 occurs at
0x15d7146. The proof checks the relative fields without claiming dominance
of this load over all paths.

A disjoint caller at 0x29af2ac uses the same slot and the same two offsets
from r15 via esi and r12d. Its XOR selector agrees for tags 0 and 1.
This matches the seed swap in `src/net-utils/vendor/tokio-1.53.1/src/runtime/context/runtime.rs`
and handle dispatch in `runtime/scheduler/mod.rs` under that source root.
The flag is consistent with allow_block_in_place. The enclosing caller's
source name and complete control flow remain open.

The verifier reads PC-relative start and size fields directly from three
.eh_frame records using the indexed FDE addresses. It independently hashes
the 376-byte target and the linked slice at offset 815 from
`research/work-items/RE-002-node115-tokio-enter-guard-link/linked-code.bin`
against the byte-window record. All bytes agree without masks.
The expect message at 0x94c73d, two rounds of 32-bit shifts, and cleanup
call to 0x5cdd130 corroborate Tokio's mutex-protected RngSeedGenerator
in `util/rand/rt.rs` and FastRand in `util/rand.rs`. Flipping bit 3 of
the first call displacement selects 0x64e1760 and fails the binding check.

## Vendored consumer test

Under `src/node115-db/vendor`, `fastrand-2.5.0/Cargo.toml` identifies
Apache-2.0 OR MIT source. The optional revm-bytecode-41.0.0 parse feature
uses phf 0.13 macros for NAME_TO_OPCODE. For these plain string keys
phf_macros-0.13.1 delegates to phf_generator-0.13.1, which requests
fastrand 2.1.0 with default features off and draws from seed 1234567890.
This is a candidate build-time path. No active node Cargo edge is assumed.

The native probe passes all 154 names from src/opcode.rs in declaration
order to the actual generator. It checks every resulting slot through
phf_shared and verifies the chosen key against fastrand. Python independently
recomputes the draw using the wrapping increment and folded product from
fastrand src/lib.rs. The first draw is 0xe207de9eb6020399. Flipping the
seed low bit while retaining the original displacements misroutes 154/154.
The ELF contains neither that original little-endian key nor the contiguous
31 displacement pairs, two required opcode names, or either literal u64
WyRand constant. These checks exclude this intact table representation.
They cannot exclude optimized code, discarded tables, alternate inputs or
build-only usage. No fastrand version, exact Tokio release, full build or
new completion gate is established.

## Offline replay

Python 3.12.14, Capstone 5.0.7 x86-64 detail mode, pyelftools 0.33 and
rustc 1.95.0. The script compiles local rlibs sequentially and runs only
the host probe in a temporary work directory. The input stamp hashes
relative paths and content digests for the opcode and macro sources and
the four probe dependencies' manifests and Rust sources. No captured
execution or Cargo resolution. The isolated replay used a copy of the
prior linked file at its repository-relative location.

```sh
p=research/work-items/RE-002-node115-local23-fastrand-proof
python3 -B "$p/verify.py" >work/recheck
diff -u "$p/offline.log" work/recheck
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

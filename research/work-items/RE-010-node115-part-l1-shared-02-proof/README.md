# RE-010 #3914 paired event context calls, l1-shared-02

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `ada01a7998f7d37a75afc1b06bcb7a4d156f4fbf`. Boat reported missing
Git objects during sync. The crate, permutation source tree and vector file
match the available origin/main `b7afab26968638c5f50e58fd5f8796fe725a398a`.

## Observed

RE-005-node115-event-context-id left six memory-fed calls open. A focused
.text E8 rel32 search for 0x421dc00 followed by decoding from indexed FDE
starts located the pairs below. The replay checks these six FDEs and the
callee against .eh_frame, decodes through each caller end, checks exactly two
direct calls per caller and follows the local branches to a common join.
See trace.txt for the first instruction trace and all xrefs. Addresses are ELF VAs.

| Caller | Forced zero | Loaded qword | State mode |
| --- | --- | --- | --- |
| 23e88a0 | 23e8fb4 | 23e90d2 | b9a |
| 23ea310 | 23eaa34 | 23eaba0 | b9a |
| 58fabd0 | 58fb3ed | 58fb7d3 | 170a |
| 58fc770 | 58fd033 | 58fd3ef | b9a |
| 58fe4d0 | 58feced | 58ff0d3 | b9a |
| 5900070 | 5900933 | 5900cef | 170a |

At 0x23e8f70 LEA and INC form RDX + RBX + 1 modulo 2^64. SAR by
63 broadcasts the original RBX sign bit. AND masks the sum. JE goes to
the block loading R8 from [R14+0x58] on tag 1. A result of one takes
the XOR R8D path on tag 1. Other results skip both blocks. Both tag
checks compare a dword, with two 16-byte zero stores on mismatch.
Both blocks copy 32 bytes into the same slots and set R15B to one.
The bypass clears R15D and skips the copy. The verifier checks register,
spill, offset and flag variations in all six bodies.

## Interpretation and limits

The new Rust function in src/node115-event-context-id/paired.rs takes the
LEA terms and already extracted fields. Option models whether the local
copy occurs. This distinguishes bypass from a written zero buffer.
The third input can carry all 64 bits of the separate +0x58 field at
the call boundary. Upstream field producers, feasible live values,
business meanings, the second flag and downstream consumers remain open.
No node execution, whole-caller reconstruction, compiler identity,
registerable byte windows or gate changes. The existing spot charge path
still forces zero. The only Rust dependency is the local permutation
adapter pointing at node115-sponge-permutation/lib.rs.

## Offline replay

Python 3.12.3, pyelftools 0.32, Capstone 5.0.7, Rust 1.95.0. From root:

```sh
p=research/work-items/RE-010-node115-part-l1-shared-02-proof
make doctor
make verify
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py" >work/part02.trace && cmp work/part02.trace "$p/trace.txt"
export CARGO_TARGET_DIR=$PWD/work/part02-target
cargo +1.95.0 test --workspace -j2 --locked --offline --manifest-path src/node115-event-context-id/Cargo.toml
cargo +1.95.0 test --workspace -j2 --locked --offline --manifest-path src/node115-event-context-id/Cargo.toml --release
```

debug.txt and release.txt record 13 passing tests each. The new integration
test in tests/behavior_emulation_115.rs reuses 20 existing callee outputs
from RE-010-node115-l1-shared-behavior-emulation/vectors.tsv with synthetic
caller operands around bit 63, wrap, selectors 0/1/2/MAX and tag 0x101.
These are static caller expectations with previously recorded callee results.
The verifier also changes the authenticated caller copy's displacement
at 0x23e90b9 to 0x50 in memory and requires rejection at 0x23e90b6.

An initial edit to lib.rs failed make verify because the RE-005 manifest
pins that file. It was restored. The standalone paired.rs module imports
the real crate and is included by the integration test. It is not exported
by the pinned library or wired into a larger caller.

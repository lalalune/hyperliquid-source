# RE-001 #3906 | What is behind the sender's last channel release?

Foundation dependency, Linux x86-64 node #115, ELF virtual addresses in
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference b0d6f2521f with the sibling foundation sender and lock probes.
New evidence MIT. Static only. One rust-core comparison, no gate change.

## Observations

The [sender map](../RE-001-node115-foundation-subscriber-drops/) releases
the channel through slot 0x64e5b80. Its RELATIVE addend 0x5a8bd00
identifies an already counted Arc finalizer. At 0x5a8bd0e that finalizer
calls 0x5a43f70 with allocation +0x80. The callee occupies the complete
.text FDE [0x5a43f70, 0x5a4403d). It calls 0x58193b0 with the queue
address and queue +0x120. It exits the pop loop when clearing bit 0
of the returned dword at +16 produces 1,000,000,000. Otherwise it
decrements a strong count via the first word, calling through slot
0x64e4cb8 at zero. From +0x128 the block walk follows links at +0x308
and frees 0x320 bytes per block. This fits 32 slots of 24 bytes plus
32 bytes of metadata. The nullable waker at +0x80 has a tail dispatch
through vtable +0x18 and a separate exceptional dispatch.

## Build and checks

Run from repository root on Linux x86-64 with Rust/Cargo 1.95.0, Bash,
binutils, Python 3 and pyelftools 0.33. Only the initial locked fetch may
require network access.

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-008-node115-consensus-sender-arc-drop-bytes/Cargo.toml
d=research/work-items/RE-001-node115-foundation-subscriber-channel
python3 "$d/verify.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x5a43f70 --stop-address=0x5a4403d artifacts/node/115/hl-node
```

[Build](build.sh) checks the locked RE-008 sender packet and hashes the
vendored Tokio 1.53.1 tree. It adds two pointer accessors to a work/
copy to retain the private pop and bounded channel drop instances.
No Tokio function bodies or inline attributes are changed. The message
layout uses Arc<Vec<u8>> and Instant as witnesses. A separate crate
retains the Arc finalizer. With two codegen units and ThinLTO the default
rotation and cold call site limits yield an 88-byte drop. Setting them
to 4 and 75 yields 205 bytes in two builds. No linked program is run.

[Verifier](verify.py) checks both builds' bytes, relocation entries
and unwind records. The [body](body.bin) matches 189/205 raw bytes
and 185/185 outside five four-byte fields. The [records](windows.json)
pin all PLT32 and GOTPCREL fields, each with addend -4. Short and
extended bodies and low-bit flips at all 205 positions are rejected.
One relocation-qualified comparison, zero raw-equal, zero unmatched.
Register via the verifier's `--register` option followed by `make catalogue`.

## Exception discrepancy and limits

[Offline log](offline.log) retains both exception records. CFI agrees
after four extra trailing zero bytes in the rebuild. The LSDA differs.
Both have a cleanup at +0xa6. The protected range begins at +0x20
and ends at +0x2e on #115 but +0x4c in the rebuild, including the
indirect Arc release at +0x49. Both unprotected ranges then end at
+0xbc. This is a real metadata gap despite agreement on instructions.

An additional build with LLVM `-force-import-all` has the target LSDA
and still matches the 205 bytes outside the same fields. It receives
no separate credit. LLVM emits failed imports for external declarations
even though rustc exits successfully. The log records the count and
sample messages. Full diagnostics stay under
`work/re001-subscriber-channel/imports/diagnostics.log`. This sensitivity
to ThinLTO imports does not establish the original compiler settings.

The already registered queue pop at 0x58193b0 and Arc finalizer at
0x5a8e7c0 match outside their fields (469/478 and 51/57 raw).
The pop panic Location agrees on list.rs:416:45 but the paths have
different lengths. Neither control receives credit here. Original
message type, waker referent, allocator identity, CIE, personality,
placement and whole-component identity remain unresolved. Next test
whether cross-crate knowledge of the Arc release's unwind behavior
explains the shorter protected range.

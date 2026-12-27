# RE-004 #3908 · Compile the display-name lookup with its caller

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Assets, ELF virtual addresses. Tested with base
`3a2ab957b183a2955a8848616ff36a956d078d9c`. The input packets, assets
shard and vendored dependencies are unchanged at
`8bf9867cbffe32a5f335b85e251438a00fc1a71a`.

## Question and result

Can the [display helper](../RE-004-i3908-spot-token-name/) use the
[compiled lookup](../RE-007-i3916-risk-book-side-of-exact-3c087b0/)
directly? Main already records 331/331 placed bytes in
`research/byte-windows/assets-spot-token-name.json`. Its caller model
declares an external outcome function taking a reference to 28 words.
The new build replaces that declaration with a Rust call on the embedded
Book and uses the lookup's Side and LookupError types. The compiler now
resolves one previously undefined reference to a function in the same
object. Both complete bodies retain all fixed bytes.

| ELF range | Raw equal | Outside RELA |
| --- | ---: | ---: |
| 0x421b2e0..0x421b42b baseline and joined | 287/331 | 287/287 |
| 0x3c087b0..0x3c08902 joined | 310/338 | 306/306 |

At caller +0x14, `48 8d 72 48` selects the receiver at +0x48.
The result buffer starts at rsp+8 and the caller reads its tag at rsp+16.
The call at 0x421b300 is GOT-indirect. Its object relocation at +34
changes from undefined outcome to the defined 338-byte STT_FUNC side_of.
The target displacement `5a a7 2c 02` equals 0x64e5a60 minus four minus
0x421b302. The node's R_X86_64_RELATIVE there selects 0x3c087b0.
Only this edge is placed here. Logs give both raw bodies and all masks
as decimal offset/type pairs, four bytes each, addend -4.

## Reproduce from repository root

Use Python 3 with pyelftools (tested 0.33), rustc +1.95.0 and installed
x86_64-unknown-linux-gnu std. Provide a writable TMPDIR for temporary builds.

```sh
set -o pipefail
p=research/work-items/RE-004-i3908-compiled-421b2e0-115
shasum -a 256 artifacts/node/115/hl-node
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$p/replay.py" baseline | diff -u "$p/baseline.log" -
python3 -B "$p/replay.py" joined | diff -u "$p/offline.log" -
```

The replay pins both MIT source hashes, builds the three vendored
libraries from the lookup packet's Cargo.lock and Cargo.toml paths with
rustc, and includes contract.rs in l1/src/spot_meta.rs while preserving
the unwrap coordinates. In a temporary copy it removes the book module's
forbid(unsafe_code) lint to export its six existing public functions with
no_mangle. This keeps the helper entry points visible to ThinLTO.
The positive lookup bodies are unchanged. Two codegen units expose
the objects with one jobserver job. No linking or execution occurs.

Two clean joined builds must agree on both bodies and relocation records.
The checker rejects a receiver shifted to +0x50, an undefined reference,
a one-byte destination shift and a source control returning B for A
(336 bytes). The trial without exported helpers failed
at 330 caller bytes and 971 lookup bytes under ThinLTO.

This supports a compatible shared type model. Original Rust types,
ownership, further helper and data placements, linked layout, unwind
integration and whole-ELF identity remain open. No new registered bytes
or gate credit. Assets identity stays false. Next compare the two
IndexMap get_index_of instantiations reached by the compiled lookup.

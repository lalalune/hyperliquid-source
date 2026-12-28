# RE-012 · #3927 · Shared message cleanup at 0x230bc90

Target Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis on `34afb8657a23`. All addresses are ELF virtual addresses.

## Caller and attribution

The [runtime inventory](../RE-012-node115-node-runtime-function-inventory/inventory.tsv)
includes the 1,604-byte destructor starting at 0x2c83b40. At 0x2c83c36
it advances by 376 and at 0x2c83c40 it calls 0x230bc90. The exception
table directs a failure into cleanup, where 0x2c84025 advances by 376
and 0x2c8402f calls the same helper. The [earlier build](../RE-002-node115-rust-core-p04-drops/README.md)
used a stand-in whose row destructor measured 297 bytes. It left the
775-byte helper unresolved.

The consensus copies at 0x2a95520 and 0x2dd8f00 call the same helper at
offsets +0x100 and +0x4ef. The row's storage, dispatch, shared-buffer
slots and certificate calls fit the [consensus message model](../RE-008-node115-consensus-identity-batch-17/source/messages.rs).
These observations support registering one window under consensus.
The ownership table had no assignment for this start. The original
crate and names remain inferred. No second registration or first-party
runtime body is claimed.

## What the compiler reproduced

The first word selects one of eight relative entries at 0x5ea2f0 or
returns without work. The nonnegative case reaches entry zero. Negative
values use the low result of adding 0x8000000000000001 modulo 2^64
before the unsigned bound check. Slots 2 and 6 return. Slot 1 releases
two shared buffers, including the second if the first unwinds. Slot 7
releases a single buffer. Slots 0 and 4 pass a header or timeout
certificate to separate helpers. Slot 3 releases a ring with 96-byte
elements or drains a tree.

Slot 5 starts at 0x230bd77. A word of 2 at row +8 skips the snapshot.
If stakes are present the callback at 0x230bd8f uses row +40. Both exits
read the peer-set tag again. The normal path drains the set inline. The
exceptional path calls 0x246e3a0 with row +16 for a live set. The last
map at +96 uses a 32-byte ring stride or a separate tree iterator.

[The Rust probe](row.rs) uses the earlier message layouts with separate
destructors for the header, timeout certificate and stakes. Iterator users
keep three tree steps out of line. A plain optional field produced 767
bytes and retained the tag across the callback. A guard and an explicit
64-bit volatile reload model the two observed loads and cleanup paths.
This is a compiler input choice. Volatile source semantics, original
field types and the contents of plain data are unknown.

| Comparison for [0x230bc90, 0x230bf97) | Equal bytes |
| --- | ---: |
| Raw post-ThinLTO compiler body | 711 / 775 |
| Outside 18 disjoint four-byte RELA fields | 703 / 703 |
| Placed at observed destinations | 775 / 775 |
| Separately reconstructed jump table | 32 / 32 |

[The verifier](verify.py) checks the entire compiler symbol against one
FDE. It constructs each displacement from the assigned address and RELA
addend, verifies the zero input fields, resolves five dynamic slots and
checks the resume import. Switch destinations come from the object's
table relocations. The normalized CIE, personality, CFA program, LSDA,
sites, filters and types agree using `tools/unwind_compare_115.py`.
[records.json](records.json) retains the raw body, field list, differences,
switch offsets and unwind bytes. [placed.bin](placed.bin) is the result
of relocating that compiler output.

Placement depends on this image. Helper extents in the build and target
respectively are 174/443, 60/262 and 1,705/200 for the separate callbacks
and 922/938 for each tree step. Even the equal-length set and map helpers
receive no comparison credit here. Whole-program linking, data identity,
the other runtime callees and full component identity remain open.

## Evidence

Change types: non-ui

Test results: Two matching offline Rust 1.95.0 builds. Four tests cover the
whole body, every byte position and relocation addend, both length errors,
all eight switch entries, unwind corruption, a wrong GOT binding and
both caller paths.

Proof of change: The [call-target list](../RE-012-node115-node-runtime-call-target-closure/targets.tsv)
now resolves this shared target. Its 888 counted runtime functions are
unchanged. No acceptance gate changes.

Runtime logs: [offline.log](offline.log) records the compiler, inputs,
raw comparison, helper lengths and tests. No captured code was executed.
Run from the repository root with the existing locked offline dependencies.

```sh
p=research/work-items/RE-012-i3927-shared-message-drop
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh"
python3 -B "$p/verify.py"
python3 -B tools/run_tests.py --only test_node_runtime_shared_message_drop_115.py
```

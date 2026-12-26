# RE-012 #3927 · Drop of the operation awaited in reader state 4

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `e558ef9e57044b574eaedf34351c5647cdc0fb97`. Component node-runtime.

The [parent reconstruction](../RE-002-node115-rust-core-p04-drops/)
left the child of the 316-byte reader as an opaque operation. This
packet compares only its complete FDE [0x2ac07c0, 0x2ac08af).

## Evidence

The reader at 0x2aa1c40 checks the tag at +0x14c. On tag 4 the
instruction at +32 passes the object at +0x160 to the call at +39.
The reader's exception table covers those five call bytes with landing
pad +275. The child splits on its own tag at offset zero.

| Tag | Saved state and data offsets in the child | Out-of-line drop |
| --- | --- | --- |
| 3 | +0xd98 selects the nested operation. +0xd90 and +0xd8a select +0x58 or +0x4b8 before suspension | 0x2a9d0a0 |
| 3 | suspended value +0x8f0, flag +0xd89 | 0x2aa3f90 |
| 4 | +0x3b0 and +0x3aa select values at +0x60 or +0x2b8. Their tags at +0x108 and +0x360 must be 3 | 0x2a9e630 |
| 4 | suspended value +0x118, flag +0x3a9 | 0x2a9de10 |

At +167 and +191 the child calls the two suspended drops. On normal
return each clears its own flag. On unwind, the exception table sends
+167 to +222 and +191 to +205. The pads select the same flag offsets
as the corresponding normal paths and resume through 0x63f0a50.
The replay resolves its PLT slot to the dynamic symbol _Unwind_Resume.

## Reconstruction and limits

The [Rust source](stage.rs) builds two nested awaits. rustc supplies
the state machines, drop flags, branches and cleanup code. The leaf
types are the MIT compile-only layout models from lines 20–39 of the
[p01 probe](../RE-012-node115-node-runtime-p01-probes/harness/src/lib.rs).
Their addresses are retained so the drops stay out of line. No
assertion is made about equality of these helpers, payload types,
poll behavior, original source syntax or final link order.

The short path groups a future with eight words. Giving those words
to the same async function as a separate argument instead preserves
the 239-byte length and all eight relocation records. It changes
three fixed bytes at offsets 106, 116 and 163. This constrains the
observed layout without uniquely identifying the source type.

Two fresh builds agree on all code, relocation and unwind records.
207/239 bytes agree in the relocatable body, including all 207 bytes
outside fields. Eight observed R_X86_64_PLT32 destinations, each with
addend -4, yield 239/239 raw-equal bytes in the placed file, zero
normalized-only and zero unmatched. No masks. The CIE, CFA program,
personality and LSDA agree. See [records](records.json) and the
[offline log](offline.log). No gate change.

## Reproduce

From the repository root using Python 3.14.5 and rustc 1.95.0 with
x86_64-unknown-linux-gnu installed, on macOS arm64:

```sh
p=research/work-items/RE-012-i3927-two-await-drop
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$p/replay.py" | diff -u "$p/offline.log" -
python3 -B -m unittest discover -s tests -p test_two_await_drop_115.py
```

The driver compiles objects only. Neither the captured program nor
the probe runs. The tests reject every one-byte mutation, a swapped
pair of landing pads, the split capture and corrupt relocation metadata.

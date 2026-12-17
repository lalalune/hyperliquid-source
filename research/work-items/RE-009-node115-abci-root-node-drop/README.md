# RE-009 #3923 · Root node slot drop, both copies (0x41c70d0, 0x3d95590)

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [root-group helpers](../RE-002-node115-elf-root-groups/README.md) call
0x41c70d0 at 44 sites to drop the previous value of a child slot. That
packet left the drop open. This packet rebuilds it and its second copy
0x3d95590, which 0x41c70d0 calls for every child and which calls itself.

## Evidence

Change types: non-ui

Proof of change: [probe.rs](probe.rs) is the RE-002 `groups.rs` model
with one change: the leaf payload is `std::io::BufWriter<Sink>`, 0x798
bytes, where `Sink` is a stand-in writer whose `Drop` clears a nonzero
`u32` at offset 0x90. [record.py](record.py) compiles it with rustc
1.95.0 (`-Clto=thin -Ccodegen-units=16`, as RE-002) and compares the two
out-of-line `drop_in_place<Option<Node>>` instances with the native FDE
bodies.

| Native | Compiled symbol | Bytes | Non-relocation equal | Relocations bound |
| --- | --- | ---: | ---: | ---: |
| 0x41c70d0 | local copy | 316 | 280 / 280 | 9 |
| 0x3d95590 | `.llvm.` shared copy | 316 | 280 / 280 | 9 |

Both are relocation-qualified: 632 bytes, newly registered as
`node115-fp-abci-root-node-drop-41c70d0` and `-3d95590` (no prior window
overlapped either extent). Bound destinations: `_rjem_sdallocx` through GOT
0x64df4a0 (4 per copy), `panic_in_cleanup` through GOT 0x64df4c0,
`_Unwind_Resume` 0x63f0a50, the payload drop 0x41d4490, and the element
drop: 0x41c70d0 calls 0x3d95590 and 0x3d95590 calls itself, exactly as the
local copy of the probe calls the shared `.llvm.` copy. An opcode
mutation is rejected and a destination mutation is detected for each.
The 44 call sites of 0x41c70d0 all lie in registered RE-002 root-group
windows; no registered abci window calls 0x3d95590.

Observations (bytes): `Option<Node>` uses the `Vec` capacity niche:
0x8000000000000001 is `None`, 0x8000000000000000 is the boxed leaf,
anything else is the child `Vec` of 24-byte elements. The leaf box is
0x798 bytes. Its drop calls 0x41d4490 with the box pointer, then frees a
`Vec<u8>` at +0, then clears a nonzero dword at +0xb0.

Inferences: the leaf payload is `BufWriter<blake3::Hasher>`. [payload.py](payload.py)
checks statically that 0x41d4490 tests the `panicked` byte at +0x18 first, loads
its writer from GOT 0x64df510, which resolves to 0x160b3a0, the registered
`node115-blake3-update-160b3a0` window, carries the panic location
`library/std/src/io/buffered/bufwriter.rs:211:29` of rustc 1.95.0
(`BufGuard::remaining` in `flush_buf`) and drops the static
`WriteZero` message `failed to write the buffered data`. So 0x41d4490 is
`<BufWriter<Hasher> as Drop>::drop` with `flush_buf`, the inlined
`Hasher::write` and the guard drain inlined. The 0x778-byte inner value has
the blake3 1.8.5 `Hasher` size: a 0x70-byte `ChunkState` at +0, whose
`buf_len` and `blocks_compressed` bytes 0x160b3a0 reads at +0x68 and +0x69,
the 32-byte key at +0x70, and the `ArrayVec<[u8; 32], 55>` chaining-value
stack at +0x90, whose `u32` length the drop clears when nonzero
(`ArrayVec::clear`; the elements are Copy). The probe body of 0x41d4490 is
not compared: with the prebuilt std and `-Clto=fat`, rustc 1.95.0 keeps the
`BufGuard` drop out of line and emits a 219-byte `BufWriter` drop against 348
(offline.log), so that function stays open.

Unknowns: which state is hashed through each leaf, and the exact
rustc/std build settings that inline the std helpers into 0x41d4490. The
`Sink` fields in the probe are layout stand-ins only.

Controls: with `Sink` lacking the `Drop` impl, and with the RE-002 stand-in
payload in place of `BufWriter`, rustc emits no out-of-line instance of
the drop at all, so neither reproduces the native functions.

Test results: [test_abci_root_node_drop_115.py](../../../tests/test_abci_root_node_drop_115.py)
rechecks both bodies against the binary, the relocation masks, a byte
mutation, the bound destinations, the call sites and the registry windows.

Runtime logs: [offline.log](offline.log), rustc 1.95.0 on Linux x86-64. No
captured code was run. No gate change.

## Reproduce from repository root

```bash
python3 -B research/work-items/RE-009-node115-abci-root-node-drop/record.py --out work/abci-root-node-drop
python3 -B research/work-items/RE-009-node115-abci-root-node-drop/payload.py
python3 -B -m unittest tests/test_abci_root_node_drop_115.py
(cd research/work-items/RE-009-node115-abci-root-node-drop && sha256sum -c MANIFEST.sha256)
```

Pass --write to regenerate bodies.bin and compiled.json.

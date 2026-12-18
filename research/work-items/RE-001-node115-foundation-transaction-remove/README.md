# RE-001 #3906 | RPC transaction removal and tree fallback

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline 50268e8fab. Static analysis of two complete ELF VA ranges.
No gate change. No execution of node, visor or compiled probes.

## Observations

The [RPC store study](../RE-010-node115-rpc-store-fifo/) identified the
transaction FIFO caller. Both calls at 0x57e6b5f and 0x57e6c9b decode from
0x57e69b0. Each moves R14 and R15 into RDI and RSI before the direct call.
The record in [offline.log](offline.log) includes the call bytes.

* [0x4ddd570, 0x4ddd743) tests the high-bit sentinel. On the tree path
  0x4ddd5a1 calls 0x51d94e0 with the tree at map+8, then tests length
  against 32 even on a miss. On the ring path 0x57f5ee0 searches by
  comparing 32 bytes. The value at 0x4ddd64b comes from row+32 with
  stride 40. The shorter side moves through 0x5818130. A miss returns
  zero. During cleanup the nonzero result is decremented atomically at
  0x4ddd726. Only the last owner calls through 0x64e4cb8.
* [0x51d94e0, 0x51d969c) searches the tree with 32-byte keys and calls
  0x4d33260 on a hit. After decrementing length at 0x51d95e1, a flagged
  root replacement requires a root and positive height. It releases a
  552-byte node and returns the saved pointer. On unwind the same
  reference-count cleanup uses 0x64e4cb8. The check compares both
  relocated sysroot Location records and paths, including entry.rs
  614:42 and node.rs 618:9, and the 33-byte assertion at 0x913418.
* Slot 0x64e4cb8 resolves to 0x5a8e7c0, whose 57 bytes match the
  compiled Arc slow path outside two deallocator references. The
  buffer capacity at +16 is the release size in bytes. Releasing the
  final weak reference frees 40 bytes. Both operands use 0x64df4a0.

## Reproduce from the repository root

```sh
p=research/work-items/RE-001-node115-foundation-transaction-remove
out=work/re001-transaction-remove
bash "$p/build.sh" "$out"
python3 -B "$p/check.py" "$out" > "$out/replay.log"
cmp "$out/replay.log" "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x4ddd570 --stop-address=0x4ddd743 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x51d94e0 --stop-address=0x51d969c artifacts/node/115/hl-node
```

Linux x86-64 rustc 1.95.0 (59807616e, LLVM 22.1.2), std, direct rustc
ThinLTO, no Cargo graph. [build.sh](build.sh) gives all options. It uses
the MIT [base map](../../../src/node115-base/src/l1_map.rs) and
[allocator interface](../RE-001-foundation-entry-2dba5e0/allocator.rs)
with unresolved imports. The build copies the map unchanged. The probe
takes both removal addresses. [bridge.rs](bridge.rs) instantiates
shared Arc cleanup upstream. Omitting it produces a direct call and
a rejected 466-byte parent and 437-byte tree helper. These choices and the Arc of a byte vector
are sufficient layout and compilation witnesses. The original names,
type and crate boundaries remain unknown.

## Compiled comparisons

| Start | Allocation | Codegen units | Raw | Outside fields | Fields | LSDA |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 0x4ddd570 | Foundation | 5 | 440/467 | 435/435 | 8 | 40 B |
| 0x51d94e0 | rust-alloc | 5 | 400/444 | 400/400 | 11 | 36 B |

Two builds agree on both functions, operands, helper observations and
unwind records. The parent relocation names the matched tree symbol in
the same build. During exploration four codegen units gave a 648-byte
parent, and 256 gave 743 bytes with a 247-byte tree helper. Five
units produce both target extents together. Only
object RELA PC32, PLT32 and GOTPCREL displacements (four bytes,
addend -4) are excluded. All target destinations are checked separately.
Shortening, extending and flipping the low bit at every byte including
every displacement all fail. LSDA contents agree. CIE bytes excluding
the personality field and FDE range, augmentation size and CFI excluding
trailing zero padding agree. Linked unwind pointers remain open.

The ring search, collector, tree destructor, wrap copy and tracking
helper also agree outside fields, with their destinations recorded.
The 689-byte tracking helper reaches 0x4d29260 twice. No additional
helper credit. Transitive helpers, allocator and panic implementations,
unrelated data, other callers and whole-ELF identity remain open.
Next compare the block removal sibling at 0x4ddf0e0 and its tree path.

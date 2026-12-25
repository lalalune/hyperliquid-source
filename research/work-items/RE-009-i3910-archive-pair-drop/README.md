# RE-009 #3910: what does #115 0x26b51d0 drop, and does the archive-block row type reproduce it?

- Component ID: storage (EVM archive block reader, `src/node115-db/archive-block`); the function is
  `core::ptr::drop_in_place` glue for storage types, so the window is registered as storage with
  dependency rust-core (as the BlockBody drop 0x26ac2d0 it calls).
- Target release and full SHA-256: hl-node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: origin/main 324cbb2224 (no source under src/ changes)
- Claim status: observation (target code run in the offline interpreter; static bytes) plus a
  relocation-qualified rebuild from the production row type. One window registered.
- Scope included: 0x26b51d0..0x26b5488 (696 B, one complete FDE), its single caller (the range scan
  0x2698000 landing pad at 0x26984f8) and the pair construction at 0x269838c..0x26983af.
  Excluded: the callees (already registered windows, hooked in the run), every unwind path at run
  time, and the range scan's own byte identity.

## Reproduce

```
python3 -B research/work-items/RE-009-i3910-archive-pair-drop/verify.py     # static facts + 156 target runs + 6 mutants (~2 s)
bash research/work-items/RE-009-i3910-archive-pair-drop/rebuild.sh [OUT]    # rebuild, then match.py --elf
python3 -B research/work-items/RE-009-i3910-archive-pair-drop/match.py      # replay records.json / rebuilt.hex
python3 -B research/work-items/RE-009-i3910-archive-pair-drop/controls.py   # 5 builds, controls.log
```

verify.py uses Python 3.12 and the unmodified shared `tools/x86_115.py`. The rebuild is cargo/rustc
1.95.0 `--offline --locked`, `lto = "thin"`, overflow checks, codegen-units 16 for the probe crate,
linked with `-Wl,--emit-relocs` so match.py can read `.rela.text`. Every crate in Cargo.lock is a path
patch to vendored sources already in the repository (the patch table of RE-009-i3910-archive-scan),
except that bytes resolves to `src/node115-l1-block-number-precompile/vendor/bytes-1.11.1` instead of
1.12.2. The node is never executed; no network. [offline.log](offline.log) is the run.

## Evidence

The caller. At 0x2698337 the scan calls the value decoder 0x26985d0 into rsp+0x4f8; word 0 == 2 is
Err. On Ok, 0x269838c..0x26983a1 copies 0x3d8 bytes from result+8 to rsp+0x120, 0x26983a7 stores the
height at rsp+0x110 and 0x26983af stores result word 0 at rsp+0x118. That is a `(u64, row)` pair of
0x3e8 bytes with the 0x3e0-byte row at +8; it is then copied into the Vec (stride 0x3e8). If grow_one
(0x26983c8) unwinds, the landing pad 0x26984ed..0x26984f8 passes rsp+0x110 to 0x26b51d0. A rel32
scan of .text finds no other caller or jump (verify.py).

The glue (FACTS in verify.py; pair offsets, row offset = pair offset - 8):

| Pair offset | Row field (production type) | Drop in #115 |
| --- | --- | --- |
| +0x48..+0x68 | header `extra_data: bytes::Bytes` (vtable, ptr, len, data) | `call *0x20(vtable)` with rdi = &data |
| +0x338 | `CheckedBlock.body: BlockBody<EthereumTxEnvelope<TxEip4844>>` | call 0x26ac2d0 |
| +0x380 | `receipts: Vec<ReceiptWire>` (0x28-byte elements) | inline loop calling 0x2310540, then sdallocx cap x 0x28 |
| +0x398 | `system_txs: Vec<SystemTxWire>` (0x120 bytes) | call 0x2327e80 (&Vec), then sdallocx cap x 0x120 |
| +0x3b0 | `read_precompile_calls: UniqueMap(L1Map)`: cap == isize::MIN selects the BTreeMap arm | VecDeque: two slices to 0x24af750, sdallocx cap x 0x38; BTreeMap: IntoIter built inline, call 0x24812e0 |

The height and `highest_precompile_address` need no drop. Inferred from the table: the target row has
the production field layout at every offset the glue reads.

bytes version. 0x26b51e8 is `add rdi, 0x60`: the Bytes vtable drop receives `&mut data`. bytes 1.12.0
changed this ("Pass vtable data by value (#826)", CHANGELOG of the vendored 1.12.2), and with 1.12.2 the
rebuilt glue loads data by value instead (controls.log). So #115 was built with bytes < 1.12.0;
1.11.1 is the newest such release vendored here, which is also what RE-009-node115-archive-value-ownership
needed for the log and receipt drops. The exact 1.11.x release is not identified. Follow-up commit: src/node115-db/archive-block and
src/hl-node now patch bytes to the vendored 1.11.1 (RE-009-node115-archive-joins re-pins the
archive-block Cargo.toml and records why its results are unchanged). Runs:
[bytes-pin.log](bytes-pin.log).

## Implementation and comparison

Target runs (verify.py): 4 receipt (cap, len) shapes x 3 system_txs shapes x 13 read_precompile_calls
shapes = 156 pairs. The map shapes cover VecDeque cap 0, empty, full, contiguous and wrapped slices
(head + len > cap), and the BTreeMap arm with no root, a leaf root and a height-2 root. Each run logs
every hooked call and sized free in order. The log must equal a Python reference of Rust drop order
over the production layout: field declaration order (block, receipts, system_txs, read_precompile_calls),
`Vec` drop (elements, then dealloc only when cap != 0), `VecDeque::as_mut_slices` (both slices empty
when len == 0), and `BTreeMap::into_iter` (front and back `Root(root, height)`, length = len, both None
without a root). Result: 156/156 equal; 116 distinct target instructions executed (the normal path; the
unwind paths are not run). Mutation controls (byte patches, each detected): receipt stride 0x20: 78
vectors differ; cmovae -> cmovb: 84; jno -> jo: 156; system buffer cap << 4: 104; entry size 0x30: 60;
Bytes data at +0x58: 156.

Rebuild: probe.rs builds `pairs::push`, `Vec<(u64, CheckedArchiveRow)>::push((h, row))`, which has the
target's shape (the pair is built, then grow_one may unwind and drop it). CheckedArchiveRow is the
production type from src/node115-db/archive-block. Result (match.py): the rebuilt
`drop_in_place::<(u64, CheckedArchiveRow)>` is 696 B. 608 bytes are raw-equal, and the 88 that differ
all lie in the 24 relocation fields (96 bytes). Every field resolves to the same callee on both
sides: BlockBody drop 0x26ac2d0, ReceiptWire drop 0x2310540, `<Vec<T> as Drop>::drop` 0x2327e80,
btree IntoIter drop 0x24812e0, `[(Address, UniqueMap)]` drop 0x24af750, Vec<ReceiptWire> drop 0x26b3210,
Vec<SystemTxWire> drop 0x26b5ba0, UniqueMap drop 0x26ad4f0, `_Unwind_Resume`, and through .got sdallocx
and panic_in_cleanup. Every direct callee is an FDE start. 0 non-relocation differences. The link has
two copies of the glue (two codegen units). match.py binds the first; the second also has all 177
instructions in equal runs on the normalized comparison (controls.log).

The other functions in `pairs` only set the inlining context. controls.log shows each one's effect:

| Control | Rebuilt glue |
| --- | --- |
| baseline | 696 B, 177/177 instructions in equal runs |
| bytes 1.12.2 (the production pin) | 693 B, 118 in equal runs (data by value) |
| no TransactionWire users | 776 B, 164 (Vec<SystemTxWire>::drop inlined into the glue) |
| no IntoIter users | 616 B, 153 (BTreeMap::drop called, not inlined) |
| no push user | no out-of-line pair glue |

The target shows why. 0x2327e80 inlines the SystemTxWire drop but calls the TransactionWire drop
0x23097b0 out of line. In the target BTreeMap::drop is inlined and calls IntoIter::drop 0x24812e0.
Inferred: in #115 those drops have other users in the same codegen unit. This is consistent with the
26 direct callers of 0x2327e80 found by the rel32 scan.

## Results and limitations

- 0x26b51d0 (696 B): drop glue of the range scan's `(height, CheckedArchiveRow)` pair. Behaviour equals
  the Rust drop semantics of the production layout on 156/156 target runs, and the production type
  rebuilds it with 0 differences outside relocations. One window is registered:
  `node115-storage-archive-pair-drop-26b51d0`, research/byte-windows/storage-archive-pair-drop.json.
- Layout: every row offset the glue reads equals the production CheckedArchiveRow layout. This covers
  the drop-relevant fields only. Field offsets of Copy fields (most header words, the address) are not
  constrained here.
- Not established: the exact bytes 1.11.x release; the source shape of the scan 0x2698000 itself (the
  RE-009-i3910-archive-scan rebuild is 1,405 B against 1,484 B). Unwind paths were compared as bytes
  only, not run.
- No progress gate changes.

Next question: does switching src/node115-db/archive-block (and src/hl-node) from bytes 1.12.2 to 1.11.1
keep every packet that pins their manifests green? If it does, land the pin change with this packet's
0x26b51e8 evidence, coordinated with the archive-joins owner.

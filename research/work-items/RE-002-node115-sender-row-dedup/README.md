# The next entry of a sorted list of channel senders while a B-tree is built

- Component: foundation; dependency: rust-alloc. Issues: #11390 (rust-alloc).
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `b4d3b0b27b`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function(s) of the node (567 bytes, 548 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet; every differing byte lies in a relocation field. The harness text was written for this packet except for the allocator shim, which is adapted from tikv-jemallocator (see Origin). The types are stand-ins worked out from the binary, and the compared code is library code that the compiler emits for them. The harness uses the published crate `tokio` 1.53.1 (MIT) as a Cargo dependency; nothing is copied from it. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Raw equal | Build | Compiled function |
| --- | ---: | ---: | --- | --- |
| `0x4d5b660` | 567 | 548 | main | DedupSortedIter::next over a vector of 20-byte keys and 16-byte values that hold a tokio bounded Sender [stand-in types] |

Builds: `main` is `harness/Cargo.toml`, target `tx`, 256 units.

## What the function does

`BTreeMap::from_iter` sorts its rows and passes them through `DedupSortedIter`, which skips a row whose successor has the same key. `0x4d5b660` is `next` of that iterator with the row drop inlined. Its only direct caller, `0x4cc44d0`, is the `bulk_push` of the same row; RE-002-node115-alloc-p04-btree-values matched it and established the row: a 20-byte key and a 16-byte value with the sender in its first word.

## What the comparison fixes

- The skipped row drops a bounded sender: a count at +0x1f0 of the shared block, `Tx::close` at +0x80, the receiver's waker at +0x100, then the `Arc`.
- The slow part of the `Arc` drop is reached through a GOT slot, twice. The compiler does that when a crate below already contains that instance. The harness therefore drops one sender in the small crate `up`; in the probe of the p04 packet, where one crate does everything, the function has 551 bytes and calls it directly.

## Not confirmed

- Whether the match needs `entry`, `retain` and `insert` in [harness/src/main.rs](harness/src/main.rs). They are three further users of the row and its drop in the same crate, besides the
  collect that is compared. No build without them is recorded, so they may be build devices.

- The message type of the channel. The called `Tx::close` walks blocks of 0x320 bytes, so 32 messages take 0x300 bytes and one takes 24; with the harness's `Vec<u8>` that callee has equal bytes. Any other 24-byte type fits as well. `Arc::drop_slow` (`0x5a8bd00`) is another body in our build, so it is bound by its place.
- The second word of the value (two 32-bit words here, never read).

## Referenced functions

| Compiled symbol | Node address | Registered as | Basis |
| --- | --- | --- | --- |
| `_RNvMNtNtNtCsfocdiiWXeNT_5tokio4sync4mpsc4listINtB2_2TxINtNtCslNYArtu3iFV_5alloc3vec3VechEE5closeCseFetDqYrQYP` | `0x581b8c0` | tokio (1.44.2) _ZN5tokio4sync4mpsc4list11Tx$LT$T$GT$5close17hef944022f442934fE | equal body |
| `_RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup` | `0x1680cab` | rustc 1.95.0 _RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup | equal body |
| `_Unwind_Resume` | `0x63f0a50` | not registered | static or table |
| `_ZN5alloc4sync16Arc$LT$T$C$A$GT$9drop_slow17h3f35578ec1ec198eE` | `0x5a8bd00` | same compiled body as node115-fp-consensus-5a8d420 (0x5a8d420), but 1 of 4 callee/data referents differ: +0xf 0x5a42870->0x5a43f70. Concrete type not  | different body: 330 bytes built, 109 in the node |

## Origin and build options

- [harness/jem/src/lib.rs](harness/jem/src/lib.rs) is adapted from the published crate tikv-jemallocator 0.6.0, `src/lib.rs` (MIT OR Apache-2.0, Copyright (c) 2014 Alex Crichton;
  [license text](../../../src/node115-risk-spot-keyed-refresh/vendor/tikv-jemallocator-0.6.0/LICENSE-MIT)). The test that picks the alignment flag, the size and null assumptions, the calls
  chosen in `alloc`, `alloc_zeroed`, `dealloc` and `realloc` and the derive line of `Jemalloc` are upstream's. An earlier version of this README said that the whole harness text was written for this packet.
- `verify.py` passes `-Csymbol-mangling-version=v0` to rustc. Whether that option changes the bytes is not tested.
- The header line of that file was changed after the recorded build. No code line changed, and the harness has not been built again since.

## Replay

```sh
python3 -B research/work-items/RE-002-node115-sender-row-dedup/verify.py --controls   # stored bodies
python3 -B research/work-items/RE-002-node115-sender-row-dedup/verify.py --rebuild    # cross build with rustc 1.95.0, offline
```

# RE-002 node 115: unstable-sort entry (ipnsort) of 0xb8-byte rows keyed by a 32-byte hash

Issue 11390 (rust-core part p08). Node 115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static only: the probe is compiled, never run, and
the node is read as bytes.

**Result.** A probe program compiled with Rust 1.95.0 (ThinLTO, overflow checks, three codegen units) emits one
function that equals the complete .eh_frame FDE `0x5bd0a80..0x5bd0dd5` (853 bytes) of node 115 in every byte outside
its four relocation fields. The comparison resolves every operand: three calls through the `memcmp` GOT slot
`0x64dfb50` and the tail jump to `quicksort` at `0x5bd1040`, which
[RE-002-i3929-core-sort-layouts](../RE-002-i3929-core-sort-layouts/README.md) already registers. The window is
registered in `research/byte-windows/dep-rust-core-p08-ipnsort-b8.json`, tagged `component: foundation`,
`dependency: rust-core`: generic core library code, not first-party credit. The raw output is in `offline.log`.

| Start | Bytes | Function | Row stand-in |
| --- | ---: | --- | --- |
| `0x5bd0a80` | 853 | `core::slice::sort::unstable::ipnsort`: finds an existing run, reverses a strictly descending one, else tail-calls `quicksort` with limit `2 * ilog2(len \| 1)` | `RowB8([u8; 32], Option<u64>, [u64; 17])`, ordered by the hash at 0 |

The part list labelled this FDE `insertion_sort_shift_left`; that label is wrong.

## Observations (node bytes)

- The only reference to `0x5bd0a80` is the GOT slot `0x64ec238` (an R_X86_64_RELATIVE entry). Its only user is
  `call [rip+...]` at `0x5bd0316` in `0x5bcf8c0` (2,764 bytes, owner unknown), right after `cmp rbx, 0x15; jae`;
  below 21 rows that function calls `insertion_sort_shift_left` `0x5bd0980` instead. This is the inlined
  `core::slice::sort::unstable::sort` split of `sort_unstable_by`.
- The comparison is `memcmp(a, b, 32) < 0`, the row stride is 0xb8, and the inlined `reverse` swaps each row as 23
  eight-byte words (no vector moves).
- `ipnsort` takes only the slice (rdi, rsi) and passes `edx = 0` (no ancestor pivot) and `ecx` = limit to
  `quicksort`: the comparison-closure argument is gone. The neighbours `median3_rec` `0x5bd08b0`,
  `insertion_sort_shift_left` `0x5bd0980`, `heapsort` `0x5bd0de0` and `quicksort` `0x5bd1040` sit next to it and are
  already registered (sysroot-btree-sort and core-sort-layouts packets).

## What fixes the body (inferences tested by builds)

- The RowB8 `ipnsort` of the core-sort-layouts harness is 853 bytes in its 16-unit crate but differs: it keeps the
  closure pointer (`mov [rsp], rdx` ... `mov r8, [rsp]`) because `quicksort` is in another unit there. In its one-unit
  crate it is 285 bytes because `reverse` has two callers (the `_by` and `_by_key` sorts) and is not inlined. These
  were scratch builds of that harness and are not kept.
- The probe has a single RowB8 sort. For the node body, `ipnsort`, `quicksort`, `heapsort` and `median3_rec` must be
  in one codegen unit (LLVM then drops the unused closure argument), while
  `core::ptr::swap_nonoverlapping_bytes::swap_nonoverlapping_chunks::<8>` must be in another (otherwise it is inlined
  into the reverse and the row swap is vectorised with `movups`). `controls.py` shows the failure mode: at one and
  two units the function is 575 and 609 bytes with 22 `movups` store opcodes.
- The 84 filler functions in the probe (the root module and `mod y`) are a build device that sizes the units. rustc
  merges into the N-th largest unit; `mod y` (2,084 statements) stays larger than the sort unit until that unit has
  taken `ipnsort`, `heapsort` and `median3_rec`, and then takes the `core::ptr` unit. The partition was designed
  with the codegen-unit simulator of
  [RE-012-node115-tcp-write-polls](../RE-012-node115-tcp-write-polls/README.md) and checked against rustc (159/159
  items, in `offline.log`). The filler is not a claim about the node; the node's caller crate is unknown.
- The simulation uses a copy of the probe without the jemalloc allocator, because the simulator's stand-in linker
  cannot link build scripts. The allocator only adds items to the largest unit; the match of the real build shows the
  predicted split (closure argument dropped, swap not vectorised).

## Unknowns

- The concrete row type and the crate of the caller `0x5bcf8c0`. Its neighbours are alloy-trie cleanups
  (`HashBuilder`, `ProofRetainer`), so the rows are probably trie rows keyed by a 32-byte hash; not proved.

## Files

- `src/bin/ipnsort_b8.rs`, `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`: the probe (MIT).
- `rebuild.py`: build, object scan and comparison, imported from
  [RE-001-node115-alt-l1map-ops](../RE-001-node115-alt-l1map-ops/rebuild.py); without `--build` it compares the stored
  body with the node again.
- `controls.py`: the probe at other codegen-unit counts.
- `register.py`: writes or checks the registry shard and the evidence digests.
- `records.json`, `bodies.bin`: the comparison record and the compiled body.
- `offline.log`: every command behind the numbers above and its output. `MANIFEST.sha256`: digests.

Test: `python3 tools/run_tests.py --only tests/test_p08_ipnsort_b8_115.py`.

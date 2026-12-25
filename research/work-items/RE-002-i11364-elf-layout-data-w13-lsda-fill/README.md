# RE-002 #11364 elf-layout-data w13: zero fill at the end of Rust exception tables

Target: node #115 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Section `.gcc_except_table`.
Shard: [`research/data-windows/elf-layout-data-w13-lsda-fill.json`](../../data-windows/elf-layout-data-w13-lsda-fill.json).

## Question

After the RE-002 waves, 141 KB of `.gcc_except_table` in the extents of tables whose FDE and `.text` window are
registered was still open. A census (2026-12-25, base `0133994d44`) split it into 112 KB of nonzero bytes (exception
tables that no node FDE names) and 29 KB of 1 to 3 zero bytes right after a registered table. This packet closes the
zero bytes, and only those.

## Observation (rustc 1.95.0)

[probe/p.rs](probe/p.rs) compiled with `rustc +1.95.0 --crate-type=lib -C opt-level=3 --emit=obj,asm` gives one
`.gcc_except_table.<fn>` section per function with `sh_addralign` 4. In the assembly, each table opens with
`.p2align 2, 0x0` and closes with `.p2align 2, 0x0`. Section sizes are 40 and 28 B, and both end in zero bytes
([offline.log](offline.log)). A Rust table section therefore ends with zero bytes up to the next multiple of four.
RE-002-node115-unwind-data-windows/register.py (`rust_table`) and the w1 packet (`with_end`) already add these
bytes to their own tables. Other registrars (w3, w4, w6, w10, w11, elf-data-core-dec24-w1,
fp-l1-shared-i3914-unwind) registered the table without its fill.

## Method ([register.py](register.py))

For every node FDE whose CIE is the one whose personality slot the node's dynamic relocations bind to
`rust_eh_personality` (`0x103d604`):

1. the FDE record lies whole in registered `.eh_frame` windows of other shards. Its CIE and LSDA pointers are
   decoded from those windows' source bytes and must equal the node FDE list (placement);
2. the table is parsed with `tools/unwind_compare_115.parse_lsda` from the **source bytes of registered
   `.gcc_except_table` windows of other shards**. All its bytes `[L, E)` must be registered;
3. if `E` is not a multiple of four, the fill is `[E, R)`, `R = E` rounded up. `R` must not pass the next table that
   a node FDE names, and no other shard may hold any byte of `[E, R)`;
4. the fill is generated (`bytes(R - E)`) and must equal the node's bytes;
5. the function's `.text` window is registered with the FDE's extent; its owner becomes the window owner.

The node is read only to compare and to place, never copied. One window per fill (fills are separated by tables).

## Result

| | Fills / windows | Bytes |
|---|---:|---:|
| 1-byte fills | 612 | 612 |
| 2-byte fills | 714 | 1,428 |
| 3-byte fills | 9,265 | 27,795 |
| **Total** | **10,591** | **29,835** |

Of the 35,427 Rust tables whose parsed end is not a multiple of four, 24,808 fills are already held by other shards.
Those are the padded tables of RE-002 and w1. 28 fills are left out because their FDE is not fully registered.
Across all 35,427 candidates, held ones included, the node's fill bytes are zero (0 nonzero) and no fill passes the next table (0).

`byte_progress.load_coverage` accepts the shard: all 202,307 node115 data windows are raw-equal, 19,889,717 B
(this packet's 10,591 windows included).

## Checks

```
python3 -B research/work-items/RE-002-i11364-elf-layout-data-w13-lsda-fill/register.py              # import (2 runs, same digests)
python3 -B research/work-items/RE-002-i11364-elf-layout-data-w13-lsda-fill/register.py --check
python3 -B research/work-items/RE-002-i11364-elf-layout-data-w13-lsda-fill/register.py --self-test
python3 -m unittest tests.test_elf_layout_data_w13_lsda_fill
python3 tools/byte_window_overlaps.py
```

The self-test rejects a fill that claims the last table byte, a fill one byte longer, a fill placed 4 bytes later, a
`__gxx_personality_v0` table, a changed node byte and a missing table window. The unchanged control is accepted.

## Unknowns and gaps

- The 112 KB of open nonzero bytes in these extents are complete exception tables that no node FDE names. They are
  probably the tables of functions that identical-code folding removed. Placing them cleanly needs the compiled objects
  (section order inside each codegen unit), so this packet does not touch them.
- Tables of C++ objects (`__gxx_personality_v0`, 4,677 FDEs) follow GCC's alignment and are out of scope here.
- Rerun the import after other shards register more Rust tables. It is from-scratch and deterministic.

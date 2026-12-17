# RE-009 #3923 | ABCI history entry cleanup at 0x2782c30 and 0x2dff370

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `8d937f7e7fdb51b859b17a612e625be1f04f3457`. Component `abci`.
Question raised by [record](../RE-009-node115-abci-history-record-entry-copy/README.md)
and [pop_first](../RE-009-node115-abci-history-pop-first/README.md) — can one
layout reproduce the out-of-line drops and distinguish the second tree's row size?

## Evidence

Static ELF VAs, complete .text FDE ranges checked against .eh_frame_hdr and
complete rustc STT_FUNC sections. Counts below are for two disjoint instances
of one compiler-generated destructor. Both call the same destinations.

| Range | Caller sites checked | Equal raw | Equal outside RELA |
|---|---|---:|---:|
| 0x2782c30..0x2782d08 | record 0x2754dc0, 0x2754dff | 192/216 | 192/192 |
| 0x2dff370..0x2dff448 | pop_first 0x2dd0331, insert 0x2dbeb27 | 194/216 | 192/192 |

0 raw-equal, 2 relocation-qualified, 0 unmatched in this selection. The two
targets share one 216-byte compiler output in bodies.bin. Neither is new
first-party logic. No component gate change.

* At +0x10 negation selects the minimum signed capacity niche for the tree at
  +0x18 (call 0x246e590), skips zero capacity and otherwise frees capacity
  times 40 bytes through sdallocx. The record landing pad at 0x2754e39 calls
  0x2779400, reproduced by the same probe's Rows drop (35/35 outside RELA).
* +0x30, +0x38 and +0x40 supply the second tree. The normal loop calls
  0x2447f90, the cleanup path calls 0x246e3a0 which also calls 0x2447f90.
  Its iterator uses length at 0xe6 and edges at 0xe8. The clone site
  0x2754d42 calls 0x245e760. At 0x245e9c0 and 0x245e9c7 it loads 4+16 bytes
  and 0x245e9ed forms five times the index for a scale-four write.
* [compiled.json](compiled.json) lists every instruction site and decoded
  destination. Mask only four bytes each at offsets 27, 51, 167, 198, 206,
  212 (PLT32 or GOTPCREL, addend -4). Bind by compiler symbol and ELF
  destination, including sdallocx and panic_in_cleanup via RELATIVE slots,
  and _Unwind_Resume via PLT. The helpers section records separate comparisons
  for existing windows, with no extra credit.
* The two drops also agree with compiler CFI and the complete 32-byte LSDA.
  Compare the CIE except its personality displacement [19,23), the FDE except
  its CIE reference and PC [4,12) and LSDA displacement [17,21). Resolve
  these fields independently via source RELA and target relative addresses.
  Both personality slots resolve through 0x64efa28 to 0x5cad7b0. Personality
  implementation identity remains open.

## Implementation, controls and limits

[entry.rs](entry.rs) uses the existing allocator probe and Rust 1.95.0 std.
No Cargo dependencies or link step. The local model uses a 16-byte marker,
a compact deque or tree of 20-byte keys and 16-byte values, and a second
tree of 20-byte keys with unit payload. This last layout supersedes the
u64/u64 stand-in for this copy. Actual names, key semantics, and whether the
last field was a set or map remain unresolved.

The wrong u64/u64 tree still passes the enclosing 216-byte drop, but only
866/906 non-relocation bytes match in dying_next. The proposed layout gives
906/906 with two CGUs. Sixteen CGUs reproduce the drops and the 139-byte
cleanup (135/135), but only 140/906 in dying_next. The two-CGU parent is
168 bytes and rejected. No single build closure is claimed. The 849-byte
0x246e590 comparison remains negative (811/825). At offsets 0x43 and 0x1f4
the probe puts the zeroing move before the register copy. Resolve that
scheduling difference next. No inference here closes insert, the allocator,
panic handling, indirect callers, whole-tree behavior or ELF identity.

## Reproduce

Run from repository root on Linux x86-64. Only compiler objects are examined.
The verifier reuses the round-outcome-map ELF reader and build flags
(`rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Awarnings
-Ccodegen-units=16 -Clto=thin --emit=obj`, also with 2 units). Two independent
16-unit builds must agree on the extracted entry symbol, bytes and RELA.
Opcode mutation fails comparison and displacement mutation changes the
decoded destination. [offline.log](offline.log) retains the run and hashes.

```sh
D=research/work-items/RE-009-node115-abci-history-entry-cleanup
python3 -B "$D/verify.py"
(cd "$D" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x245e760 --stop-address=0x245eb28 artifacts/node/115/hl-node
```

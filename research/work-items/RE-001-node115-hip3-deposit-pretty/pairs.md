# RE-001 #3929 · Where is the HIP-3 deposit pair written?

Dex-registry, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference `e558ef9e57044b574eaedf34351c5647cdc0fb97`. ELF virtual addresses.

**The pretty JSON collector writes the pair inline.** The address comes
first in the pair even though the integer precedes it in each 40-byte
row. The borrowed and owned MessagePack collectors use the same offsets.

The [field comparison](README.md) left the tuple writer open. The
[generic collector comparison](../RE-002-i3929-json-collect-seq-p10/comparison.json)
already includes 0x504df00 (decimal 84205312) using a VecMap with H160
and Q of u64. Its hex callee is a stand-in. This supplement follows the
node's argument addresses across formats and checks the actual call slots.
No new byte registration or gate change.

## Pretty JSON

The `user_to_deposit` key at 0x924e2c precedes the call at 0x5360ba6
to 0x504df00. The collector reads base and count at RSI+8 and +16.
It computes the end as base + 8 × (5 × count) and checks zero count
first. Let B be the current row saved at RSP+16.

| Instruction | Observation |
|---|---|
| 0x504e08b | Inner opening bracket |
| 0x504e0a5, 0x504e0ae | Save B+40 as the next row and B+16 as the address |
| 0x504e14e | Pass B+16 in RDX, ECX=20 and ESI=42 to 0x4e1c140 |
| 0x504e17c | Comma and newline |
| 0x504e1f5, 0x504e207 | Pass the qword at B+8 to 0x4dfe400 |
| 0x504e234 | Copy the resulting digits with no surrounding quotes |
| 0x504e2f7, 0x504e309 | Close the pair and publish the next row before the end check |

The [hex adapter](../RE-004-fees-destination/) clears R8D and calls
through 0x64e4d08, RELATIVE to 0x2eabb50. Its nonempty path writes
quotes. The [u64 adapter](../RE-005-node115-pretty-newtype-entry/)
references the 00..99 table and returns a pointer and length. The
reserve path saves and restores that pointer. Across the entire
collector, the other calls are 17 reserve sites, six calls through
RBX and two overflow slots. The only RBX assignment between the loop
setup and epilogue reads 0x64df508, a GLOB_DAT import of memcpy.

## MessagePack comparison

The [earlier writers](../RE-001-node115-hip3-backstop-writers/) identify
the two collectors. The [borrowed call list](../RE-007-i3920-ownership-decisions/callees.tsv)
includes their shared pair writer. Both cursors start at B+8 and advance
by 40 bytes. This makes cursor+8 the same B+16 that pretty JSON uses.

* At 0x5297b91 the borrowed collector puts cursor+8 in R13. One path
  supplies R13 and R14 to 0x5310810 at 0x5297bd0. The other passes
  those pointers in turn to 0x531fe80 and 0x5321b60 at 0x5297c74 and
  0x5297c91.
* The owned calls at 0x52ccf8d, 0x52cd04b and 0x52cd07b all pass
  cursor+8 in RSI and the cursor in RDX. The latter two share address
  setup at 0x52cd034 on entry and 0x52cd0ba on repetition.
* At 0x531081d the pair writer saves RDX in R14 and forwards RSI in
  RDX to the first element helper. The second receives R14. Both sets
  of element helpers have the same 20/42 conversion operands and an
  eight-byte unsigned input, consistent with the [reader model](../RE-007-node115-dex-registry-identity-batch-10/).

## Limits and replay

Assume valid containers and normal System V returns. These selected
projections do not identify the first eight or final four bytes, prove
a particular Rust container or test actual balances. The fixtures
vary those bytes independently of the projected fields and check zero,
one and three rows, including leading zeroes and u64::MAX. These are
synthetic layout tests. Twelve independent low-bit mutations in the
last bytes of selected instructions must fail. No captured code runs.

From the repository root with the pinned FDE index. Checked with
Python 3.14.5, macOS arm64, Capstone 5.0.7. [pairs.log](pairs.log)
records raw instruction bytes with exclusive ends and the two ELF
relocations.

```sh
p=research/work-items/RE-001-node115-hip3-deposit-pretty
python3 -B "$p/pairs.py" | diff -u "$p/pairs.log" -
PYTHONPATH=tests python3 -B -m unittest test_hip3_deposit_pairs_115
```

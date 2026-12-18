# RE-004 #3908 · Pair validation for two state layouts

Assets, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 1ea4c907f5. Both .text FDEs are assets in the
[residual ledger](../RE-001-node115-fde-residual-ledger-s3/residual.tsv).
The [dispatch packet](../RE-009-quantities-deploy-dispatch-115/)
provides context for the second pair of calls. Only static analysis
and the independent Rust tests are used here.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0 run

```sh
p=research/work-items/RE-004-pair-checks-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/replay.sh"
b=artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x55cd8a0 --stop-address=0x55cdd26 "$b"
objdump -d -Mintel --start-address=0x55cdd30 --stop-address=0x55ce1b6 "$b"
objdump -d -Mintel --start-address=0x55c11d3 --stop-address=0x55c1240 "$b"
objdump -d -Mintel --start-address=0x55c1643 --stop-address=0x55c16b0 "$b"
```

[replay.sh](replay.sh) runs four tests per layout and builds each
twice with ThinLTO, one codegen unit, O3 and overflow checks. Only
the standard library is needed. See [offline.log](offline.log) for
versions and hashes and [records.json](records.json) for raw target
bytes, compiled hashes, caller bytes, typed relocations and frames.

## Evidence

| FDE | Caller | ECX zero / one | Table | Mode 4 callee |
| --- | --- | --- | --- | --- |
| 0x55cd8a0 | 0x55c1580 | 0x55c1666 / 0x55c16ab | +0x44d8 | 0x55cfa30 |
| 0x55cdd30 | 0x55c1110 | 0x55c11f6 / 0x55c123b | +0x3968 | 0x55cf5d0 |

A signed minimum at the table selects a tree. The tree compares
20-byte keys with memcmp via RBX. The deque uses 0x57f8390 and a
bounds check before wrapping the index and addressing 40-byte rows.
A missing key, nonzero first word or mismatched byte at value +8
returns tag 0x166. Otherwise the code forwards the key with the
iterator from +0x398 to 0x5347de0. The ring stride there is 168.
It passes a pointer to zero to 0x51d87e0 and rejects nonzero remaining
length with the same tag. Only an empty result reaches mode 4.
Success writes 0x1a2. Other results copy the 112-byte envelope.
Both paths drain through 0x51e1590. Unwinding uses 0x5242320.

## Implementation and comparison

[pair.rs](pair.rs) models membership as a set of indices with zero
removed. Only tests supply the selection predicate, removal effect
and final handler. They cover both map forms, absent and wrong keys,
flag mismatch, empty, zero-only and residual indices, and propagation.
The internal return convention, comparison to a present tuple and
separate owning iterator interface matter. An exported validator
returned the output pointer in RAX. A destructuring guard changed
branches. Neither earlier object qualified.

[check_pair.py](check_pair.py) checks each STT_FUNC against its whole
FDE, validates direct and indirect edges, resolves the memcmp slot
and unwind PLT entry and places four-byte PLT32 and GOTPCREL operands
with addend −4. CFI agrees outside frame link fields and the CIE
personality displacement. Each root has 40 matching LSDA bytes.
The two helpers have no LSDA. Every placement reproduces every byte.

| VA | Raw equal | Fields | Masked matches | Byte and destination mutations rejected |
| --- | ---: | ---: | ---: | ---: |
| 0x55cd8a0 | 1124/1158 | 10 | 1 | 1168 |
| 0x55cdd30 | 1124/1158 | 10 | 2 | 1168 |
| 0x57f8390 | 477/492 | 5 | 8 | 497 |
| 0x5242320 | 135/139 | 1 | 175 | 140 |

The two unplaced bodies differ at 14 bytes of table offsets.
The other masked match for the short layout, 0x2c57e90, fails the
placement check and calls 0x2c59480 at +0x338. It receives no credit.
Only the two distinct validation bodies enter [bodies.bin](bodies.bin).
The shared helpers are supporting comparisons only.

## Limits

The row contents, error variants and registration names are projections.
Collection, removal and mode handlers are six-byte forwarders versus
504, 273 and 1115 bytes. The draining step is 767 versus 834 bytes.
Runtime memcmp, the personality implementation, downstream semantics
and whole ELF linkage remain open. No vtable operand in these bodies.
No gate requested. Which rows contribute indices through 0x5347de0?

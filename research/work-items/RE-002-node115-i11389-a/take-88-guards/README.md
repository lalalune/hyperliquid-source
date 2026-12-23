# RE-002 #11389 · Which rows do the two cleanup guards own?

Foundation, rust-alloc. Linux x86-64 node #115, ELF VAs, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 59aa6145598a4dbec74df55c77ce687dbc660dce.

## Evidence

This resolves the range question left by RE-001-i3906-slice-guard.
At 0x2f10992 the caller initializes base and cursor to the same R12,
end to base + 88 times R14, and the count at +32 to 5000.
The call at 0x2f109c5 passes the iterator by address. At 0x2eea610
the loop stops at end, advancing cursor and destination by 88 per
successful step until the allowance runs out. Zero allowance skips
the loop. Thus for N valid original rows, K = min(N,5000).

The normal slice drop at 0x2eea6c0 gets the advanced cursor and
(end - cursor) / 88, covering [K,N). Before this call, the collector
saves base, K and capacity at rsp+8 and empties the source iterator
(capacity zero and pointers 8). On unwind, the first guard receives
the saved triple and owns [0,K) and its allocation. The second receives
the emptied iterator and has no live rows or allocation left. This
also covers N <= 5000 where the suffix is empty. A caller branch
bypasses the collector entirely. The interpretation assumes valid Vec
inputs and the landing pad documented by the earlier LSDA analysis.

## Comparison and controller handoff

Both direct Rust builds of Take<IntoIter<Row>>.collect() emit both
helpers. Use offline.log placed hex for the following existing windows.

| ID | FDE | Object | Placed |
| --- | --- | --- | --- |
| node115-slice-guard-2ee7920 | [0x2ee7920,0x2ee7976) | 72/86 | 86/86 |
| node115-i3929-hse-2ee76e0 | [0x2ee76e0,0x2ee7753) | 101/115 | 115/115 |

Each placement uses four S+A-P fields, no masks. Slice VA comes from
the parent normal edge, sized release from the prior scratch model
and RELATIVE slot, resume from PLT. All omissions and single-bit
changes at every byte fail. A 104-byte row differs at 2 and 10 fixed
bytes respectively. The representative row and allocator come from
../sort-scratch-88/rows.rs. No payload type, imported function,
LSDA equality, recursive slice match (1251 vs 934 bytes), additional
coverage length or gate claimed. The collector itself gives 264/308
raw with 24 fixed differences around the source reset. Next test
whether independent codegen reproduces that instruction ordering.

## Reproduce

From root with make fde-index, Python 3.12.3, Capstone 5.0.7,
GNU binutils 2.42 and rustc 1.95.0. Temporary objects only.
Flags, hashes, FDE rows, instructions and controls are in offline.log.

```sh
d=research/work-items/RE-002-node115-i11389-a/take-88-guards
python3 "$d/check.py" | diff -u "$d/offline.log" -
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Baseline make doctor reported analysis ready. Baseline catalogue-check
failed at byte_progress.py:390 on missing evidence pins.

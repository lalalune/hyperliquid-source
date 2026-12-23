# RE-010 #3914 · Shared nonce lookup bounds and overflow paths

Component l1-shared. Linux x86-64 node #115, artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 9319e50821b5d8d5b26f1b6c508169f364e4d192.

## Observation and comparison

The parent stopped at the panic slots. This comparison follows the actual
linked Rust callees from both Tracker::lookup and its RawTable::find.
The lookup's two index checks and find +283 share one bounds helper.
The other three find calls (+232,+267,+296) land on one overflow helper.
Both paths converge at panic_fmt. Each row below is a complete target
.eh_frame extent in linked VA coordinates with an exclusive end.

| Range | Inferred role from Rust symbol | Equal raw | Equal outside rel32 | Operand offsets |
| --- | --- | --- | --- | --- |
| 0x1680cbf..0x1680cfc | bounds | 49/61 | 49/49 | 32,51,57 |
| 0x1681da0..0x1681db9 | add overflow | 17/25 | 17/17 | 10,21 |
| 0x1680e80..0x1680eac | panic_fmt | 40/44 | 40/40 | 40 |
| 0x1689420..0x168952a | unsigned Display | 258/266 | 258/258 | 20,255 |

offline.log has both raw bodies per row, compiled .rela.text types, addends,
addresses, resolved GOT destinations and literal bytes. Mask only the eight
four-byte displacements. PC32 +10 uses a section symbol with addend 12306.
The tagged immediate 0x39 encodes 28 bytes at 0x46eadd. The following
multiply message is excluded. Bounds references the full 55-byte formatted
template at 0x4400ef. The Display callee uses 200 bytes of ASCII pairs
00 through 99 at 0x46ea12. All 283 bytes match independently linked data.

## Reproduction

From the root on Linux x86-64 with Python 3.12.3, rustc 1.95.0
(59807616e), Cargo 1.95.0 and GNU ld 2.42. Same independent probe,
locked dependencies and offline build flags as [lookup-find](../README.md).
Two recovered build outputs in work/finder1 and work/finder2 gave identical
reports via pair(). For clean temporary builds run

```sh
p=research/work-items/RE-010-node115-nonce-map-identity/lookup-find/panic-path
python3 -B "$p/check.py" | diff -u "$p/offline.log" -
```

The comparison rejects 752 single-byte code changes across both sides,
including altered destinations, and 283 changed literal bytes. No ELF
execution. No new window or gate requested. Shared sysroot code stays
counted once. The outgoing rust_begin_unwind and pad_integral edges have
matching symbol roles inferred from the probe and checked target destinations
and extents only. Next isolate the nonce insert reserve and grow calls
at 0x3ec738c and 0x3ec75ef. Full tracker identity remains open.

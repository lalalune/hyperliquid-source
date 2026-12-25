# RE-010 #3919 Exchange admission across the two state layouts

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working and reference revision 385596de8e3831d8d1c0ac583192e4671a04d5b3.
Independent MIT static analysis. All addresses are unrebased ELF VAs.

## Reproduce

From root with Python 3.12.3, Capstone 5.0.7 and GNU binutils 2.42

    p=research/work-items/RE-010-node115-modify-window-admission/paired-callers
    python3 "$p/compare.py" >work/paired-callers.log
    cmp "$p/offline.log" work/paired-callers.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: clock-return binds two call sites in one wrapper. This
comparison binds 16 sites in eight callers to that same 491-byte helper
via RELATIVE 0x64e5130 and measures every instruction of each pair.
Three additional helper pairs follow the distinct direct calls in
0x5591630 and 0x5593810. The earlier placement-accounts packet names
those wrappers. Here are the complete paired FDE comparisons.

| Larger layout | Smaller layout | Bytes per body | Raw equal | Direct calls with different targets |
|---|---|---:|---:|---:|
| 0x558bb80 | 0x5591ce0 | 2413 | 2301 | 8 |
| 0x558c4f0 | 0x558e680 | 1938 | 1832 | 8 |
| 0x5591200 | 0x558f9e0 | 1072 | 994 | 5 |
| 0x5591630 | 0x5593810 | 1699 | 1606 | 8 |
| 0x5588f30 | 0x5588d90 | 406 | 392 | 3 |
| 0x55883a0 | 0x5588670 | 705 | 687 | 3 |
| 0x559d110 | 0x559c760 | 944 | 903 | 2 |

Test results: 1,784 aligned instruction pairs, 8,715/9,177 bytes equal
without masks. All 217 differing instructions have one differing disp32
or rel32 field. The log gives both addresses, both raw encodings and the
zero-based field offset. 61 direct calls resolve identically, 50 indirect
calls use identical RELATIVE slots, and 31 RIP-relative data references
agree. The 38 non-RIP displacements differ by exactly 0xb70 within the
listed field set. This links the keyed map +0x1520 to +0x9b0 and the
admitted total +0x1618 to +0xaa8 across all four callers. The downstream
row pointer and bound at +0x4638/+0x4640 map to +0x3ac8/+0x3ad0.
The 37 remaining direct calls reach different FDE starts. No masking
or equality credit for those calls. Internal immediate jump targets
are instruction boundaries. All 149 one-bit operand mutations of
layout, common direct calls and slot calls were rejected.

Runtime logs: offline.log contains complete body hashes and all differences.
The location records resolve to perp_dex.rs 34:33, clearinghouses.rs
11:29, once.rs 219:20 and books.rs 19:47. Paths are hashed before
basename display. The table prefixes at 0x6484140 and 0x648c5f8 look
identical on disk, including size-like 112 and alignment-like 16, but
their first relocations select different functions, 0x42320d0 and
0x44e0810. Both +24 slots select 0x46ef6d0. Their Rust types remain
unresolved. The default pointer at 0x64e71a8 selects 0x64fd9b0 with
file byte +0x3c zero. Runtime initialization could change it.

## Limits

Seven target-to-target comparisons only. No new Rust window, registration,
gate, or whole-program inference. Equal extents do not prove equivalence.
In particular the transfer calls at 0x559195a and its counterpart reach
0x55806e0 and 0x5580d10 with 1,575 and 2,761 bytes respectively. Next
trace where the larger transfer diverges before crediting a shared effect.

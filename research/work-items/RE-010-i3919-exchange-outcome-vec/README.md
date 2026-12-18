# RE-010 #3919 | Outcome Vec collection at 0x2360b40

Exchange research allocation, rust-alloc dependency. Linux x86-64 node
#115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 23d4c7fb61 plus the [outcome fold](../RE-010-i3919-exchange-outcome-fold/README.md).
The prior standard Vec collector was 624 bytes. The independent MIT
collector in probe/exch/src/lib.rs reproduces the complete 618-byte
target after placement. No gate requested.

## Evidence

All addresses are ELF VAs. The FDE covers [0x2360b40,0x2360daa).
A .text scan of E8 and E9 rel32 candidates finds only the call at
0x2cfb62a, inside [0x2cfb5e0,0x2cfb744). census.py checks that edge
and the enclosing path from 0x2c59960 through 0x2784fc0 using the
outcome fold checker. It also checks the two calls back to the fold.
Indirect references remain possible.

The first fold reads an iterator with a pointer at +0x50. The two
sentinels 0x8000000000000001 and 0x8000000000000000 at result +16
lead to an empty triple (0,8,0). Otherwise the first row initializes
a 160-byte allocation. The initial length and capacity are 1 and 4.
At 0x2360c16..0x2360c5f the 88-byte state moves into the loop.
At 0x2360cf0 equality with capacity dispatches reserve with one
additional element, alignment 8 and stride 40. The loop writes a
whole row before publishing the incremented length at 0x2360c8f.
A terminal sentinel returns the prefix. The enclosing Result collector
handles any stored error.

## Implementation and comparison

The probe reuses the fold layout and iterator adapter. It replaces
the enclosing map operation with a Vec wrapper to isolate allocation.
The first row is extracted through a match inside an initializer block.
The loop uses a moved iterator and while-let. This lifetime arrangement
lets both temporary 16-byte copies share rsp+0x20. Keeping the first
value inside a Some arm gave 624 bytes in the scoped vector experiment.
Neither the original syntax nor the exact compiler options are known.

One new complete window. Two independent target directories agree.
580/618 raw, 578/578 outside ten four-byte RELA fields, 618/618 after
placement. No equal-size FDE twin shares all 578 bytes. The only
masks are the fields below. Each uses destination minus field VA
minus four. GOT values are ELF relative addends.

| Field offset | Type | Destination | Role |
|---|---|---|---|
| 48, 368 | PLT32 | 0x294df30 | Map try_fold |
| 155 | GOTPCREL | 0x64df480 → 0x6355830 | allocation |
| 468 | PLT32 | 0x231e050 | reserve |
| 537 | GOTPCREL | 0x64df498 → 0x141e264 | allocation error |
| 561, 591 | GOTPCREL | 0x64df4a0 → 0x635de30 | sized free |
| 569, 614 | PLT32 | 0x63f0a50 | _Unwind_Resume |
| 606 | PLT32 | 0x2300d30 | partial Vec cleanup |

The fold and Vec destructor from this same build match 641/641 and
116/116 bytes respectively outside relocation fields. Both are controls
only. The latter drops a Vec of 40-byte rows, with two sized-free GOT
references. The checker follows the fold and cleanup symbols from
the parent object. No other vtable or data operands occur in the parent.
It rejects individual low-bit corruption of every byte, changed symbols
and one-byte extent changes. Compiling with capacity five changes
only offsets 149 and 531 (160 to 200) and 196 (4 to 5).

The CIE agrees after placing the personality reference at 0x64efa28
(relative addend 0x5cad7b0). The LSDA agrees, including cleanup ranges
[352,372) → 597, [443,472) → 573 and [525,541) → 543 relative to entry.
The placed FDE agrees except for the record length and four extra
trailing zero bytes (88 versus 84). census.json preserves both records,
the raw target, operands, comparisons, xrefs and control bodies.
bodies.bin is the unlinked parent STT_FUNC.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3, pyelftools
0.33 and rustc 1.95.0 (59807616e, LLVM 22.1.2). census.py invokes
cargo +1.95.0 rustc -j 4 offline and locked, opt-level 3, overflow checks,
16 CGUs, ThinLTO and saved objects. The allocator stand-in is shared
with the previous collector. Unresolved external helpers are intentional.
No compiled code or capture runs. Use --save only to regenerate evidence.

```sh
p=research/work-items/RE-010-i3919-exchange-outcome-vec
python3 "$p/census.py" >work/outcome-vec.log
cmp "$p/offline.log" work/outcome-vec.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2360b40 --stop-address=0x2360daa artifacts/node/115/hl-node
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

Still open are the linked allocator and reserve implementations,
full unwind identity, iterator and conversion semantics, and the
component denominator. Next test whether the analogous vote collector
0x237d110 also needs a scoped first item.

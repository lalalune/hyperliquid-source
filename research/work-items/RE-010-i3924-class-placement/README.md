# RE-010 #3924 · Panic slots and unwind placement of the shared class lookup

Action-dispatch dependency closure for Linux x86-64 node #115. The input is
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF VAs before any load bias. Start from the MIT
[class lookup chain](../RE-010-i3924-class-lookup-chain/) at b2ddadbe4e.
Its two class gate callers at 0x5256318 and 0x5256418 share one lookup.
The [prior link](../RE-010-i3924-class-lookup-chain/records.json) retained
four wrong bytes across two bounds-check calls. Can the original rustc
objects reproduce both references and the absolute frame records?

## Evidence

[place.py](place.py) follows both gates' emitted call relocations using
the prior build. It takes the four complete FUNC sections, including the
writer selected by the hasher, and compares unmodified LLD output with a
second placement calculated directly from ET_REL. All 13 text fields start
at zero with addend -4. Each signed result uses destination + addend minus
field VA. There are three PLT32 local calls, five PC32 references to Rust
Locations and five GOTPCREL calls. No bytes are masked.

| Start | Exclusive end | Role inferred | Ordinary LLD | Sparse placement | FDE VA | FDE bytes |
|---|---|---|---:|---:|---|---:|
| 0x4ef4480 | 0x4ef4555 | get | 211/213 | 213/213 | 0xf34d18 | 60 |
| 0x4ef4560 | 0x4ef46cb | hash | 363/363 | 363/363 | 0xf34d54 | 28 |
| 0x4eff000 | 0x4eff13c | find | 314/316 | 316/316 | 0xf35a90 | 48 |
| 0x4ecead0 | 0x4ececa7 | write | 471/471 | 471/471 | 0xf33af8 | 36 |

For each panic symbol the callee VA is a prior input. Searching all
RELATIVE rows in the GOT for that addend gives exactly one slot. The
bounds panic at 0x1680cbf selects 0x64df620. Add overflow at 0x1681da0
selects 0x64df520. Compact LLD puts bounds at 0x64df528. Moving it by
0xf8 changes only the signed fields at 0x4ef4551 and 0x4eff12b. The
compact calculation must first reproduce all 1,363 LLD bytes, including
its two wrong operands. The full second comparison is 1,363/1,363 raw.

The five object Locations carry R_X86_64_64 file references. Each of
three NUL-terminated path strings occurs exactly once in target rodata.
Their addresses and the two external panic VAs yield seven full
R_X86_64_RELATIVE rows, 168 bytes. The five Location VAs are prior
layout constraints. Line and column alone would not select unique copies.
The on-disk comparison includes 120 Location bytes, 191 path bytes and
16 GOT bytes before dynamic relocation.

Each FDE starts immediately after the preceding indexed record. Resolve
its CIE using that predecessor and recompute its initial PC from the
object relocation. Require the resulting length to land on the next
indexed record. All 172 FDE bytes, the shared 24-byte CIE at 0xca6ed8
and four eight-byte header entries match. No LSDA is needed here.

## Reproduce

Run from the repository root on Linux x86-64 with Python 3.12, pyelftools
and rustc 1.95.0. The sibling build uses the locked offline indexmap
2.10.0 probe, three Cargo jobs, ThinLTO, 16 codegen units, optimization
level 3, overflow checks and rust-lld with emitted relocations and no
relaxation. Exact flags and path remaps are in
[build](../RE-010-i3924-class-lookup-chain/verify.py). Only independently
authored tests run. The capture and shared object are read as data.

```sh
p=research/work-items/RE-010-i3924-class-placement
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/place.py" | cmp - "$p/offline.log"
make verify catalogue-check
```

[placement.json](placement.json) stores both slot assignments, input
symbols and every rebuilt byte. [offline.log](offline.log) covers two
fresh builds with 2,086 single-byte mutations rejected per build.
Comparison uses file-backed PT_LOAD ranges and rejects overlap.
The result assumes the four code VAs, external panic identities, Location
layout and neighbouring frame positions. It leaves the other GOT entries,
panic implementations, full caller graph, surrounding data and whole ELF
open. No new window, first-party allocation or gate change. Next link the
two class gates through their remaining error dependencies.

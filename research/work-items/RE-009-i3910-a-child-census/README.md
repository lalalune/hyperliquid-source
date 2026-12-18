# RE-009 / #3910 — lower snapshot constructor census

Target Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `afeec0d646bb2c58296fc5a1c06088124f999478`. Component: storage.
All addresses are linked ELF virtual addresses below 0x4000000.

## Evidence

Change types: non-ui

Proof of change: This extends the two-constructor study to every fixed-size
constructor in the lower-address part of the 59-slot root dispatch map.
There are 28 distinct lower constructors. Twenty-five allocate fixed child
counts: 1, 2, 3, 4, 5, 6, 12, 15, 16 or 26. The two leaf constructors
0x14193f0 and 0x14196d0 and the 298-byte constructor 0x3d5e820 are excluded.
`cases.json` records each of the 25 addresses, its count, its 32 distinct
tables and the 34 root slots selecting those tables. Table +32 is checked
individually; shared code does not imply shared tables or field types.

The existing independently authored `SnapshotRoot::children::<N>()` supplies
all ten instantiations without any source or operand substitution. Its Rust
boundary tests now cover every observed count, zero slots, and mutation of
one slot without changing the others. Target allocation size is N*24;
capacity and length both equal N, and the first word of each slot contains
the absent Option niche. The other words are unspecified. These counts do
not establish source field names or the contents later inserted by visitors.

Test results: Fresh linked STT_FUNC extents and their FDEs agree with all 25
target FDEs, 2,396 bytes total. Raw equality is 2,196 bytes. All 2,196 bytes
outside the 50 four-byte linker fields agree. None is a raw-equal function.
`rebuilt.hex` retains the unmodified linked bytes. Each source relocation is
GOTPCREL with addend -4. The live comparison resolves the source GOT against
its ELF symbol, independently of target addresses. Every target constructor
calls 0x64df480 -> 0x6355830 (_rjem_malloc) and 0x64df498 -> 0x141e264
(alloc::raw_vec::handle_error). There are no literal, vtable or additional
call references inside these bodies. No masks cover different callees.

Five Python tests check complete comparisons, all 2,396 single-byte target
corruptions, redirected allocator/error destinations, all 32 redirected
table pointers, changed source bytes and truncated source extents. Offline
Rust tests exercise the real storage crate. See `offline.log` for results.

All 25 extents already have registry entries from the ELF root constructor
packet. This packet adds zero windows or credited bytes and changes no
shard. It does not adopt that packet's placed-operand comparisons. The two
constructors from the preceding child packet are included to make this
fixed-size table census complete, without counting them again. Existing
registry attribution remains untouched. `byte_window_overlaps.py` prints
nothing and exits zero. No acceptance gate changes.

Runtime logs: `offline.log` records independent compilation, comparisons,
corruption controls and real crate tests. Only local Rust tests ran; neither
captured executable nor the probe main was executed. `validation.log`
records repository-wide checks and their actual outcomes.

## Reproduce

From the repository root, with Python 3.12.3 and rustc 1.95.0
(59807616e 2026-04-14):

```sh
bash research/work-items/RE-009-i3910-a-child-census/check.sh
(cd research/work-items/RE-009-i3910-a-child-census && sha256sum -c MANIFEST.sha256)
```

The probe uses edition 2021, opt-level 3, ThinLTO, checked overflow,
16 codegen units, --emit-relocs and global tikv-jemallocator 0.6.0.
All dependencies use existing licensed path patches. The lockfile has no
registry URLs, following RR-03 / #11387. `verify.py --build` checks a fresh
link and the archived evidence separately; `--generate --build` regenerates
the archive. ELF/FDE parsing is reused from the prior storage vector packet.

## Remaining gaps

The complete descriptor builder 0x2b7f5b0, checkpoint selector 0x25d3f20,
and blocking point task 0x2b2be60 remain unmatched. Constructor table
bindings alone do not close visitors, drops, whole-component data or CIE
identity. The denominator remains a lower bound. Storage identity is false.
Next examine the three excluded buffered-leaf constructors and their
BLAKE3 initialization and buffer allocation bindings.

# RE-005 #3912 · Both MessagePack callers of the buffered word field

Component action-wire, Linux x86-64 hl-node #115
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 46381636e5. Can the two callers of 0x45a7400 be reproduced
including their distinct error cleanup paths?

## Evidence

ELF virtual addresses, exclusive ends. Each row covers a complete FDE
and a distinct object symbol.

| Function | Range | FDE | Raw equal | Outside RELA | LSDA |
|---|---|---|---|---|---|
| GasAuctionChange | 0x46b8da0–0x46b931c | 0x12bb67c | 1261/1404 | 1256/1256 | 113 B at 0x3477a0 |
| ContentSerializer newtype for tiers | 0x45a25c0–0x45a2c68 | 0x12b36f8 | 1541/1704 | 1532/1532 | 145 B at 0x342c44 |

The census replays RE-005-i3912-vote-rmp-struct-word's .text E8 rel32
scan and caller blocks. Both VoteGlobalAction writers (0x46bae40,
0x46c3d40) reach the gas writer through F and 0x4674750. The first
input word equal to 2 selects D, Content tag 18 and variant index 0.
Otherwise the writer allocates 320 bytes for four GasAuctionChangeParams
fields. It passes d (+16) and i (+24) to 0x466fd10, which tests for zero.
For s it passes the original first word and +8 to 0x4670310, which checks
for 1. Both Option helpers match outside relocations. At 0x46b9137
it passes m (+32) by value in r8. Success boxes the struct under E,
tag 20 and index 1. Error tag 28 leads to dropping accumulated fields.
The pointer reloads at 0x46b9221 and 0x46b92e0 precede normal and
unwind deallocation.

At 0x469c9fa RawMarginTable passes the collection at +24 with the
name UnvalidatedCollection. The callee reads length at +16, checks
scaling by 64, and reads the pointer at +8. Empty input uses address
8 and skips element allocation. The loop advances by 16, passes
lowerBound from offset 0 in r8 at 0x45a273d, then reads a byte at +8
for maxLeverage. The two newtype names are MaxLeverage and Unvalidated.
The sequence and outer box use tags 21 and 19. The malloc slot loaded
at 0x45a2674 feeds three calls via rbx. These are buffered Content
representations. Emitted wire bytes and decoder validity are outside scope.

## Implementation and comparison

The Rust model infers Option of Unvalidated NonZeroU64 for d and i,
Option of Unvalidated u64 for s and Unvalidated u64 for m. It outlines
the enum writer. Only that first-party function is credited from gas.rs.
The tier build reuses RE-005-i3912-margin-tier-sequence's driver with
the named rmp-serde root and counts one vendored-crates dependency.
Outer variants, extra generic callers, the gas driver's plain leverage
byte and the tier driver's NonZeroU8 constraint are harness assumptions.

Two clean builds agree on both object sections and all census records.
Only the 37 and 43 four-byte PC32, PLT32 or GOTPCREL operands with
addend -4 are masked. The linked bodies also pass. The census checks
the literals, slots, direct calls and _Unwind_Resume jump slot. No
vtable calls observed. CFI agrees excluding the personality displacement,
CIE distance, initial PC and LSDA pointer. Both LSDAs agree in full
including the empty filter. One bit flipped per byte fails outside RELA
and changes the resolved operand within it. Short and extended controls fail.

The driver uses rustc 1.95.0 ThinLTO, one codegen unit, opt-level 3
and -Zmutable-noalias=no via crate-scoped RUSTC_BOOTSTRAP. This retains
the pointer reloads. The tier build also disables SLP vectorization.
Restoring default mutable aliasing alone produces 1402 and 1703 bytes.
The rejected bytes and relocations are recorded. These flags and the
scratch serde inline settings are build hypotheses. Original flags are unknown.

## Limits

Both linked word helpers accept r8 but span 407 bytes versus 300.
The prior packet matches 0x45a7400 separately. Target/build sizes differ
for malloc (194/178), sized free (165/152), growth (100/94), field Vec
drop (192/176), and both Content drop targets (1005/1101). The rebuild
uses one Content drop where the target calls 0x3d90d10 and 0x46ecd10.
The 172-byte sequence Vec drop differs outside RELA. Panic, allocation
errors and personality match outside relocations as context only.
Final placement, helper closure and component identity remain open.
No gate change. Next check RawMarginTable at 0x469c820.

## Replay

From the repository root on Linux x86-64 with cached locked dependencies
and fresh output paths. Exact build options are in build.sh, versions
and comparison output in offline.log. Static only.

```sh
d=research/work-items/RE-005-i3912-vote-tier-rmp
unset CARGO_TARGET_DIR
bash "$d/build.sh" work/l75/a
bash "$d/build.sh" work/l75/b
python3 -B "$d/census.py" --builds work/l75/a work/l75/b
python3 -B "$d/census.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Initial recording adds --write to the two-build command, then runs
`python3 -B "$d/register.py"` and `make catalogue` after staging the packet.

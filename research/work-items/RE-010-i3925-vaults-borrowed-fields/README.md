# RE-010 #3925 Borrowed Vault field writers

Vaults. Static Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Based on 2fae3d5713 with the RE-010-i3925-vaults-records and vec-placement
packets. Can Rust using the actual rmp-serde and the two-representation
map iterator reproduce the Wave 1 user_states model, and can it resolve
the other remaining field writer operands in the Vault field packet?

## Evidence

ELF VAs with complete .text FDE lengths in bytes. For each row,
records.json retains the exact end, object and placed hashes, witnesses,
raw comparison, controls, CIE and FDE. No captured program execution.

| Parent call | Field | Start | Length | Unplaced raw |
|---|---|---|---:|---:|
| 0x28ba007 | user_states | 0x293e850 | 289 | 277 |
| 0x28ba022 | leader_commission | 0x293d5d0 | 126 | 114 |
| 0x28ba065 | lockup_duration | 0x2940ae0 | 126 | 114 |
| 0x28ba0e8 | s | 0x293d110 | 139 | 119 |
| 0x44a68cf | user_states | 0x44f6ac0 | 289 | 277 |
| 0x44a69b0 | s | 0x44fc0b0 | 139 | 119 |
| 0x4d7f00f | user_states | 0x4e0de30 | 289 | 279 |
| 0x4d7f079 | lockup_duration | 0x4e0dab0 | 126 | 116 |
| 0x4d7f0fc | s | 0x4e0d660 | 139 | 121 |

Among 87 FDEs of length 1451 or 1631, one in each region calls both
the independently identified 579-byte pair writer and the borrowed record.
This distinguishes the paths for a serializer borrowing a Vec from the
831-byte owned collectors. The bn iterator compiles to the same 289-byte
field body as the older Wave 1 stand-in. Concrete Rust type names and
the interpretation of the two map representations remain inferred.

| Predicted collect_seq | Pair | Record | write_str | write_f64 used here |
|---|---|---|---|---|
| 0x2229d90 | 0x2287b80 | 0x28baef0 | 0x25e8750 | 0x25e85a0 |
| 0x41763b0 | 0x41bd090 | 0x44a7470 | 0x41c6110 | separate 99-byte fields |
| 0x52a4200 | 0x5316e80 | 0x4d7f3b0 | 0x57cf860 | 0x4e380c0 |

The record calls supply string and floating-point writers by distinct
extents. The parents supply leader, allow_deposits and always_close_on_withdraw.
Check contiguous leader/user_states/leader_commission, lockup_duration
before allow_deposits and s following always_close_on_withdraw. Each
visit_map (0x2862730, 0x4444750, 0x4d623a0) references VaultRelationship
followed by normalchildparent. In the 512 bytes from normal each region
contains exactly one DU pair at 0x5fe973, 0x7d0bd5 or 0x91614a. These
are empirical layout rules chosen after target inspection.

## Implementation and comparison

Four distinct compiler sections have nine hits across .text with only
the compiler's PC32 and PLT32 operands masked. The 33 four-byte slots
include 15 literals and 18 calls. Zeroing every operand leaves all
predictions unchanged. Before placement 1,536 bytes match, including
1,530/1,530 outside slots. After S + A - P with addend -4 the result
is 1,662/1,662 raw, each placed body unique. Replace existing candidates
and retain the originals. No additional intervals or shared helper credit.
The linked build has equal 24-byte CIEs and 48/56/60-byte FDEs after
recomputing only CIE distance and initial location. No LSDA or vtable slots.
Low-bit flips at all non-slot positions, +8 mask shifts, +1 destination
changes and a one-byte truncation per window are rejected.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, Rust
1.95.0 (59807616e, LLVM 22.1.2). Run the build loop in
../RE-010-i3925-vaults-records/README.md for bn only. This uses two
locked offline release ThinLTO builds of the independent MIT harness
with time.patch, map.patch, bn.patch, overflow checks and save-temps.
From repository root run

```sh
d=research/work-items/RE-010-i3925-vaults-borrowed-fields
python3 "$d/check_fields.py" work/bn1/out work/bn2/out > work/fields.log
cmp "$d/offline.log" work/fields.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Use --write to regenerate records and bytes, --register to replace via
the vaults shard writer, then make catalogue.

## Limits

The harness's direct callees differ in extent. It emits 1172-byte
collectors, 422-byte f64 and 1307-byte string writers. See offline.log
and the independent string comparisons in RE-010-i3925-vaults-relationship.
Next isolate the 1451/1631 collector variants and compare their iterator
and error paths. Transitive helpers, other data, global unwind placement
and the component denominator stay open. No gate requested.

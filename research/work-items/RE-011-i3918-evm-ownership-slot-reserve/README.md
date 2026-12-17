# RE-011 #3918: storage-slot ownership across reserve

- Component: `evm`; worker 33; new packet only, MIT.
- Target: Linux x86-64 hl-node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Inspected source/reference revision: `1adeb7f9141e8f00ffc700769619bc631a1c700f`.
- Status: static observations and byte-provenance proof; ownership/type names
  are interpretations. No target execution or captured-code control-flow emulation.
- Scope: reserve `0x3ee1680..0x3ee1cb6`, its storage-entry caller, three
  row-transfer blocks, and table publication/release. No alt-chain files.

## Gap and overlap

`RE-011-storage-cache-load-115` and `RE-011-storage-warm-cold-115` leave
`0x3ee1680` as a reserve boundary. `RE-011-node115-sstore-journaled-db`
explicitly excludes physical growth. Existing transient-map packets establish
64-byte slot and 64-byte address-row movement; those are different layouts.
A repository Markdown search for `3ee1680` found the two loader packets and
an archived review, not a proof of this 104-byte movement. The current
seed-candidates catalogue has no entries; its target digest agrees. No new
function-coverage denominator or component assignment is inferred from that.

**New result:** growth, empty-destination compaction and occupied-destination
compaction preserve the entire storage row, not merely the key and present
value. This closes a concrete preservation obligation at the loader's reserve
boundary, including original value, transaction metadata and padding.

## Evidence

All addresses are original ELF VAs, mapped through ELF sections rather than a
hardcoded delta. The decoded FDE is exactly `0x3ee1680..0x3ee1cb6` (1,590 bytes,
392 instructions, no LSDA). Its full-body digest, FDE record, 41 internal branch
edges, four calls and selected instruction bytes are retained in
`observations.json`. Every direct branch lands on a decoded boundary. This
supports the selected body, not completeness of all node functions.

The entry helper's `0x3ed6ece` calls slot `0x64e7028`, whose RELATIVE addend is
`0x3ee1680`, after setting reserve amount 1, seed pointer `table+0x20` and mode
1. The parent loader attribution comes from the two existing packets above.

| Path | Transfer range (exclusive end) | Proven result |
| --- | --- | --- |
| New allocation | `0x3ee1808..0x3ee1856` | 104 source bytes copied to the new bucket; source unchanged |
| Compaction into occupied temporary slot | `0x3ee1a3e..0x3ee1b0a` | All 104 bytes swapped in both directions (208 byte labels) |
| Compaction into empty slot | `0x3ee1ba9..0x3ee1bef` | 104 source bytes copied; source payload unchanged but old controls marked empty |

Growth uses a 104-byte stride at `0x3ee177a`, `0x3ee17fd`, `0x3ee1804`.
The last qword at row+96 is moved as well as six 16-byte lanes. The existing
loader layout interprets the row as key[32], original[32], present[32],
transaction-id[4], cold[1], padding[3]. Our proof treats all 104 bytes as distinct
symbols, so preservation does not depend on those inferred field names.

Compaction first tests whether the destination and original index lie in the
same probe group (`0x3ee19ee..0x3ee1a04`); its branch can restore the control
without moving payload. Otherwise `0x3ee1a34..0x3ee1a38` distinguishes EMPTY
`0xff` from a pending occupied row. The swap path returns to hashing at
`0x3ee1990`; the empty path writes `0xff` to both old controls at
`0x3ee1b9e/0x3ee1ba3`, copies the row, then advances scanning. The slices prove
transfer correctness conditional on valid, appropriately distinct row pointers;
probe termination and destination selection are not proved here.

The complete body has just four calls: allocation helper `0x3ed8040`, external
slot `0x64df568` (control-mirror copy; implementation unexamined), release slot
`0x64df4a0 -> 0x635de30`, and panic slot `0x64df6b8 -> 0x1680e80`. No row
transfer invokes a drop callback. These call identities are observed, not an
allocator/deallocator implementation proof.

After successful migration, `0x3ee1c46/49/4d` publish control pointer, mask and
growth allowance. Each dominates the release call `0x3ee1c80` in the decoded
intraprocedural CFG with calls assumed to return normally. The four direct
stores through the saved table pointer are exactly offsets 0, 8, 16, 16:
there is no direct item-count (+24) or seed (+32) store. The compaction entry
cannot reach the release call. The allocation-failure continuation at
`0x3ee18d1` cannot reach any of those header stores. Effects inside callees are
outside these conclusions.

For old bucket count B, the release offset is
`(104*(B-1)+119)&~15 == align_up(104*B,16)` and the released size adds `B+16`.
Eight power-of-two boundary examples (4 through 1,024, as listed in JSON)
verify this identity and include both small-table cases. This is arithmetic
layout evidence, not a heap-execution test or support for arbitrary huge B.

## Reproduce and validation

From the assigned repository `/home/user/jobs/6`, with Python 3, Capstone 5.0.7
and pyelftools (versions retained in `checks.log`):

```sh
python3 research/work-items/RE-011-i3918-evm-ownership-slot-reserve/check.py
sha256sum -c research/work-items/RE-011-i3918-evm-ownership-slot-reserve/MANIFEST.sha256
```

`check.py` authenticates the complete ELF before decoding. It replays a static
byte-labelled transfer calculation for the three straight-line mov-only
slices, requiring exact source/destination correspondence and unchanged
16-byte guards on both sides. Each of the 40 destination-store displacements
is separately shifted by one byte; all 40 fail those semantic checks. These
are checker controls after authenticating the original target, not whole-file
hash-only rejections. No native code runs. `--record` regenerates the compact
original observations and disassembly; default mode compares retained output.
No machine-code masks, transplantation, Rust byte identity or runtime equivalence
are claimed. Independent Rust comparison: not implemented/measured.

`make doctor verify > work/worker33-doctor-verify.log 2>&1` passed (9,654 packet
manifests / 70,560 entries at baseline). Two focused replays passed. Full suite
and catalogue are coordinator-owned. No inventory or literal interpretation
was changed, so `make reproduce` was not required.

The attempted freshness fetch `timeout 60 git fetch origin main` returned 124
without output. The initial `git pull --ff-only origin main` also had not
returned when this packet was prepared. Therefore latest-main freshness and
new overlap since the inspected revision are **unverified**; cached HEAD and
origin/main were equal at the revision above. This networking limitation is
not treated as a successful fetch or bypassed with another remote.

## Remaining gaps

No gate requested. This proves selected static movement/publication obligations,
not the entire reserve algorithm, an EVM component identity, or a node build.
Allocation refusal semantics, arithmetic overflow paths, the external mirror
copy, seed initialization, complete rehash/probe behavior and allocator closure
remain open. Next resolve the reserve helper's allocation result contract and
compare complete valid-table migration against an independently authored model.

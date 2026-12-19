# RE-001 #3906 · L1Map promotion at 0x23a6010 and bulk push at 0x1d128e0

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base d99a5fc8e4. Does the 112-byte row under the [global entry
at 0x2db6ba0](../RE-008-node115-l1map-entry-layouts/) contain a
second owning map? The two candidate values have the same width.
The entry and the conversion alone cannot distinguish them.

## Call chain and boundaries

The enclosing entry calls [0x2375bf0](../RE-001-foundation-tree-collect/)
at 0x2db6c61 when collecting rows from a tree. In the opposite
direction it calls 0x23a6010 at 0x2db6d50. This promotion first
collects the deque through [0x2353f10](../RE-001-foundation-deque-collect/)
at 0x23a603c, then builds the tree through 0x1d128e0 at 0x23a60fb.
Each new function has a single direct incoming call in the .text
E8/E9 scan. Bulk push calls 0x266c860 at 0x1d12ac8 for the next distinct row.
These functions are
separate full FDEs. This packet adds only the following three.

| .text FDE, end exclusive | Independent Rust specialization | Raw equal | Outside relocations | LSDA |
|---|---|---:|---:|---:|
| 0x266c860..0x266cb12 | DedupSortedIter::next | 687/690 | 686/686 | none |
| 0x1d128e0..0x1d1333b | NodeRef::bulk_push over DedupSortedIter | 2517/2651 | 2515/2515 | 104 |
| 0x23a6010..0x23a61bb | BTreeMap::from_iter over vec_deque::IntoIter | 382/427 | 379/379 | 48 |

The 3,586/3,768 raw and 3,580/3,580 non-relocation bytes are
rust-alloc dependency comparisons. Zero raw-identical bodies.
[Original STT_FUNC bytes](bodies.bin) and [records](census.json)
include all differing offsets, the operand list and target destinations.
All CFI programs and both exception tables agree. Each body has exactly
one matching .text FDE after masking the recorded fields.

## Controlled models

[rows.rs](rows.rs) supplies the same four users to an upstream rlib
and downstream cdylib, following the [cross-crate promotion
control](../RE-001-node115-l1map-oracle-entries/). This gives a
GOTPCREL call to driftsort_main through 0x64e53a0 → 0x4f40d50.
[jem.rs](jem.rs) uses the allocator model from the MIT
[ring probe](../RE-002-node115-alloc-ring-row-units/probe.rs).
Two fresh builds agree on all 16 downstream probe objects.

Let K be ([u8; 32], u64, u64) and M be L1Map<u64, [u64; 11]>.
The three unwrapped models emit the **same 427 instruction bytes** before linking.

| Key and value | Promotion LSDA | Insertion sort at 0x26d0610 | Bulk push | Cleanup at 0x2433960 |
|---|---|---|---|---|
| [u64; 6] and (M, [u64; 4]) | differs | 513/668 length | 2604/2651 length | 219/172 length |
| K and (M, [u64; 4]) | equal | 668 qualified | 2604/2651 length | 219/172 length |
| K and (M, M) | equal | 668 qualified | 2651 qualified | 172 qualified |

The word-array key adds an exception range covering insertion sort
at +0x145 for 15 bytes. The tuple removes it. With the tuple key
held fixed, only the second owning map reproduces the bulk push and
the cleanup outside operand fields. This supports that layout among
the tested candidates. It leaves the inner types and actual field
names open. A previous one-map entry match remains valid for its
own extent. The stand-ins are independent layout witnesses.

The fourth probe wraps (M, M) in a transparent owner with an
out-of-line destructor. It uses the same tuple key. It reproduces
all 690 bytes of DedupSortedIter::next outside the call operand
to 0x26ac160 at 0x266ca88. The iterator compares 32 bytes at
0x266ca54..0x266ca68 and the other words at 0x266ca74 and
0x266ca7f. Both iterator FDEs have zero augmentation length and
no LSDA. The [pair-drop packet](../RE-001-node115-foundation-l1pair-drop-variants/)
independently identifies the target cleanup as two owners of
96-byte rows. The wrapper models this call boundary only.

## Operand and corruption checks

[census.py](census.py) requires the 47 four-byte PLT32, GOTPCREL and
PC32 fields, each with addend -4, to resolve to specific targets.
The promotion's bulk call must name the actual compiled bulk function.
The verifier checks GOT targets via relative relocations, memcpy and
memmove via GLOB_DAT, and _Unwind_Resume via JUMP_SLOT. It compares
the three assertion strings at 0x5cd6a8, 0x4585c0 and 0x5cd888.
Four 24-byte location records at 0x641fa70, 0x641fae8, 0x641fbd8
and 0x641fb00 have matching path lengths, lines and columns and
resolve to identical 91-byte alloc/src/collections/btree/node.rs
paths. Separate checks reject all 30,144 single-bit changes, all
47 operand changes, both one-byte shifts and length changes by one.

Secondary matches include the Vec iterator drop at 0x2826370 and
deduplication iterator cleanup at 0x1c5d1b0. The unwrapped bulk-push model
emits a different iterator (834 vs 690 bytes). Its selected
iterator symbol differs from the wrapped specialization. The
two drop callees at 0x1c56360 and 0x26ac160 each remain different
in this probe (158 vs 362). These are separate function
comparisons, with no linked call-graph claim. This build emits 637 bytes for the
1,233-byte deque helper, separately reproduced in the linked packet.
Helper identities beyond the checks above, transitive operands,
allocator internals, other data, original crate boundaries, final
link and whole-node identity remain open. No gate change.

## Reproduction

From the repository root on x86-64 Linux with CPUs 0–4, rustc 1.95.0,
Python 3.12.3 with assertions, Capstone 5.0.7 and pyelftools 0.33.
[Build flags](build.sh) include ThinLTO, 16 units and overflow
checks. The linker is disabled. No capture or probe is run.

```sh
set -eu
p=research/work-items/RE-001-foundation-map-promotion
d=$(mktemp -d work/promotion.XXXXXX)
bash "$p/build.sh" "$d"
python3 -B "$p/census.py" "$d" >"$d/offline.log"
cmp "$d/offline.log" "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x23a6010 --stop-address=0x23a61bb artifacts/node/115/hl-node
```

The archive was created with the same census command plus `--write`.
To register on a base without the windows, stage this packet and run
`python3 -B "$p/register.py"` then `make catalogue`. The registrar uses
register_census_delta and moves only its rows into dep-rust-alloc-02.

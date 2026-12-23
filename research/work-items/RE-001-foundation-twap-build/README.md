# RE-001 #3906 · Two sorted tree builders for a 128-byte row

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference 2911f2cf6a. Does the row from the
[TWAP insert experiment](../RE-001-foundation-insert-2dc6610/)
account for both direct callers of the same bulk loader?

The registry excludes 0x23aaf20, 0x23b1160. The [tree-word120 packet](../RE-001-i3929-tree-word120/)
already covers those bytes. The totals below include these independent
comparisons. No duplicate credit is requested.

## Observations

Each row below is one complete .text FDE and one post-ThinLTO Rust
STT_FUNC. VAs are ELF addresses and ends are exclusive. The E8/E9
scan found the following direct call sites. Each source body has
exactly one matching target extent outside its relocation fields.

| Function and range | Call sites | Raw equal | Outside fields | LSDA |
|---|---|---:|---:|---:|
| bulk_push 0x1d1e010..0x1d1ec4e | 0x23ab001, 0x23b122b | 3014/3134 | 3014/3014 | 52 |
| Vec from deque 0x2366070..0x2366731 | 0x23aaf4c | 1693/1729 | 1693/1693 | 16 |
| Tree from deque 0x23aaf20..0x23ab0a8 | 0x2dc6857 | 358/392 | 356/356 | 28 |
| Tree from vector iterator 0x23b1160..0x23b12d2 | 0x2dafec6 | 336/370 | 334/334 | 28 |

Four relocation-qualified matches, no raw-identical or unmatched
bodies. Totals are 5,401/5,625 raw and 5,397/5,397 outside 57
operand fields. The two builders use the same compiled bulk_push
symbol. Its body is counted once. The CFI programs and all 124
exception-table bytes agree. Credit is limited to rust-alloc
dependency windows. No gate change.

## Interpretation and controls

The call at 0x2dc6857 is in the 0x2dc6610 insert. Its builder first
collects rows from the ring, while the other builder, called from
0x2dafe60, starts by passing the vector iterator to 0x22c5c60.
Both call the same insertion sort at 0x26c8c40, cleanup at 0x243a630
and bulk loader. They reach different driftsort_main instances
through 0x64e5528 → 0x4f376f0 and 0x64e5710 → 0x4f3e060.
The common loader consumes DedupSortedIter and calls its cleanup
at 0x1c57510. The two specializations support the same row layout.
The meaning of the second caller and the private field names remain
inferred.

[build.sh](build.sh) uses the MIT Value layout with a String at
value +16 and the E104 model from the [exchange drop probes](../RE-010-i3919-exchange-begin-block-drops-wave2/)
as another map user. The [promotion probe](../RE-001-foundation-map-promotion/)
supplies the allocator and comparison routines. The rlib and cdylib
instantiate both collection paths with five downstream codegen units.
This reproduces both tree builders and bulk push, along with the
375-byte insertion sort, 120-byte vector cleanup and 157-byte dedup
cleanup outside relocation fields. The vector iterator helper misses
at 307/312 bytes and the ring collector misses at 854/1729. A separate
three-unit build of the same Value with the [ring probe](../RE-002-node115-alloc-ring-row-units/)
reproduces the full 1,729-byte body. These comparisons do not supply
an integrated link or establish the original compiler settings.

[census.py](census.py) checks all four-byte PC32, PLT32 and GOTPCREL
fields (addend -4), including loads of memcpy and sdallocx addresses.
It checks GOT relative relocations, memcpy and memmove GLOB_DAT slots
and the _Unwind_Resume JUMP_SLOT. It compares three assertion strings,
four Location records and the referenced 91-byte node.rs path. No
vtable operands occur in the four functions. [Raw compiler bytes](bodies.bin)
and [records](census.json) preserve all differing offsets and bindings.
The verifier rejects 45,000 single-bit mutations, each redirected
operand, ±1-byte length changes and shifted windows. Transitive calls,
allocator internals, other data, helper unwind sections and whole-node
identity remain open. Next compare 0x22c5c60 with a Vec::IntoIter
specialization from this same Value model.

## Reproduce

From the repository root on x86-64 Linux, CPUs 0–4, rustc 1.95.0,
Python 3.12.3 with assertions, pyelftools 0.33 and Capstone 5.0.7.
Sysroot only, ThinLTO, overflow checks, no link or execution. Two
fresh builds must agree on all eight probe object hashes.

```sh
set -eu
p=research/work-items/RE-001-foundation-twap-build
d=$(mktemp -d work/twap-build.XXXXXX)
bash "$p/build.sh" "$d"
python3 -B "$p/census.py" "$d" >"$d/offline.log"
cmp "$d/offline.log" "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x23b1160 --stop-address=0x23b12d2 artifacts/node/115/hl-node
```

The census command with --write produces the archive. Stage the
packet before initial registration with `python3 -B "$p/register.py"`,
then run `make catalogue`.

Rebuilt with l1_map.rs at 59acb350b5, remapping the checkout root to
`.` for stable panic paths. The probe object hashes changed. All archived
function bytes and comparison records stayed identical.

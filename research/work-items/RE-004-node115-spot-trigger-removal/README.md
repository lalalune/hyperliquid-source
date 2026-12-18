# RE-004 #3908 — Spot TWAP removal at 0x2d2d020 and 0x2d2f510

Assets, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
MIT reconstruction based on 3049e6d1c9. ELF virtual addresses, exclusive ends.
The question is whether both removal paths observed in the
[first-store replay](../RE-004-node115-spot-quantity-first-store-replay/)
can be obtained by compiling the nested maps and occupied-entry cleanup.
Two complete relocation-qualified bodies. No gate requested.

## Evidence

The caller at 0x2d2d020..0x2d2d959 has E8 references from 0x2c2f210,
0x2d305ab and 0x2d32b38. It calls 0x2d2f510 at 0x2d2d049 and tests byte
8 of the result against 2. A present value is returned in the first
variant at 0x2d2d149. Otherwise lookup continues at owner +0x18.
The second E8 into 0x2d2f510 is at 0x2d347e0. The checker scans .text
for direct E8/E9 references and decodes each hit from its enclosing FDE.
It makes no indirect caller claim.

At 0x2d2f529 the first routine selects owner +0x38. It passes the
20-byte account to 0x2db1cb0 and requires entry tag 1. The tree case
indexes 32-byte stores. The ring case indexes a 56-byte row with the
store at +24. A ring quantity key miss at 0x2d2f5f9 writes byte 2 at
output +8 and still reaches the empty-store check. A hit removes a
96-byte row. The output carries 88 bytes after the key, with a Boolean
niche at +8. After tree removal or a ring hit the routine checks for
a tree shorter than 32 at 0x2d2f779. At 0x2d2f63b or 0x2d2f947 an
empty store leads to occupied-entry removal at 0x2d2f976. It can erase
an account even on a miss. Side two performs its empty check only
after a successful removal.

The second store uses the same 20-byte account search at 0x2d2d195
and 0x2d2d7d6. On the tree path the loop at 0x2d2d0d0 calls memcmp
via r14 with length 20. At 0x2d2d1d5 the inner lookup dispatches to
tree removal at 0x243f3e0 or ring search at 0x24cd630 followed on a
hit by shifting 112-byte rows. The removed value has a Boolean niche
at byte 34. At 0x2d2d610 byte 2 gives error 212, as does an absent
account. On success an empty quantity store at 0x2d2d6a9 triggers
outer removal at 0x2d2d743. The tree call at 0x2d2d762 returns the
removed map before a demotion check below 32. The ring calls at
0x2d2d7d6 and 0x2d2d7f5 search again and erase the account. Running
success returns tag 1 at output +8 and 104 bytes at +16. The caller
has only an assets inventory lead in RE-001-node115-function-owners.

Trigger and running are inferred roles from the signal route and
[view placement](../RE-004-node115-spot-twap-placement/). The
function-owner table gives a foundation lead from two source locations.
Both are checks inside the inlined map accessors. The outer routine
selects the specific quantity store and implements account cleanup
before the second store is tried. This is the basis for allocating the
outer body to assets. Source module and original type names are unknown.

## Implementation and comparison

`check.sh` uses the existing locked spot-view harness with edition 2024
for the repository's base map. It substitutes the removal probe, applies
map.patch in the scratch copy and anchors the caller. The patch shares
the ring search, borrows the account in the entry path and uses inline
hints on generic mutable lookup and removal. The Copy constraint covers
both key types used here. No changes to the base crate. The value carriers preserve both observed niches and all other
bytes opaquely. A returned error has code 212. The other error variant
only constrains layout. The node and visor are never executed.

Without inlining map removal a scratch build emitted separate calls and
a 525-byte first-store function. Discarding the occupied pair directly
changed the drop path. Projecting its value directly in the caller
gave 1406 bytes with different stack slots. A separate value-returning
occupied-entry method gave 1387 bytes and the target stack layout.
Retaining the entry through an if-let also matters to slot reuse.

With a by-value first-store argument and forced inlining of remove,
the first store matched but the caller grew to 2814 bytes. Borrowing
the address in first while copying it for entry gave 2361 bytes for
the caller but a 1455-byte first store. Borrowing for both and using
ordinary inline hints, let-else for both misses and the same generic
remove method at both levels reproduced both bodies together.
The two account ring searches now use one object symbol. The caller's
first PLT32 relocation reaches the local first-store symbol in this
object. The checker requires its source hash to match the first record.

| Comparison | First store | Caller |
| --- | ---: | ---: |
| FDE and local STT_FUNC bytes | 1387 | 2361 |
| Raw equal | 1326 | 2292 |
| PLT32 / GOTPCREL / PC32 | 9 / 3 / 4 | 15 / 3 / 0 |
| Differences elsewhere | 0 | 0 |
| Equal after placing signed disp32 fields | 1387 | 2361 |
| Single source-byte flips rejected | 1387 | 2361 |
| Moved bindings rejected | 16 | 18 |
| Truncations rejected | 1 | 1 |

The file bodies.bin contains the unaltered compiler bodies in table order. `census.json` records
every field, symbol, addend, target, body hash and raw unwind data.
Only the four-byte compiler operands with addend -4 are placed.
The placement check requires an initially zero displacement. CFI
programs agree, as do the 24 and 60 LSDA bytes respectively. CIE personality references
and FDE placement fields remain link-time dependencies. Both panic
strings match at 0x5ee15f. The target descriptors are
base/src/l1_map/entry.rs at 64:17 and 60:13. The probe has different
source locations. GOT slots 0x64df770 and 0x64df4a0 resolve to
0x1680bd0 and 0x635de30. The unwind edge reaches the PLT at 0x63f0a50.
No local vtable reference was observed.

The first store calls seven distinct Rust helpers. These
comparisons use only object relocation fields at decoded operands.
Their own downstream bindings and exception data are still open.
All seven already have separate coverage and receive no new credit.

| Callee | Raw equal / length | Outside fields |
| --- | ---: | --- |
| Account entry 0x2db1cb0 | 893 / 984 | differs |
| Tree removal 0x243fdb0 | 508 / 536 | equal |
| Ring search 0x24c6240 | 311 / 311 | equal |
| Wrap copy 0x24dfef0 | 722 / 758 | equal |
| Demotion collector 0x2346150 | 750 / 801 | equal |
| Dying iterator 0x2442070, called twice | 140 / 938 | differs |
| Occupied removal 0x2424e80 | 285 / 302 | equal |

The caller reaches the first store plus twelve further distinct Rust
helpers. All comparisons below use functions from this same build.
The dynamic relocation at 0x64dfb50 is GLOB_DAT for memcmp, loaded at
0x2d2d090 for the call at 0x2d2d0e3. The cleanup panic slot at 0x64df4c0
resolves to 0x1680cab. External runtime bindings remain open.

| Other callee | Raw equal / length | Outside fields |
| --- | ---: | --- |
| Account ring search 0x24c55a0, called twice | 435 / 455 | equal |
| Quantity tree removal 0x243f3e0 | 627 / 654 | equal |
| Quantity ring search 0x24cd630 | 283 / 283 | equal |
| Wrap copy 0x24da590 | 539 / 566 | equal |
| Quantity demotion collector 0x237a500 | 798 / 849 | equal |
| Dying iterator 0x244ea80 | 139 / 938 | differs |
| Account tree removal 0x243f9d0 | 321 / 328 | equal |
| Account ring removal 0x24cddc0 | 241 / 243 | equal |
| Account demotion collector 0x236de50 | 564 / 610 | equal |
| Tree drop 0x2470130 | 96 compiled vs 1065 target | unequal extents |
| Tree drop 0x2471630 | 135 / 139 | equal |
| Optional map drop 0x2dee0a0 | 179 / 187 | equal |

The caller also matches 0x2d2c6e0..0x2d2d019 outside the 18 fields.
That copy calls 0x2d2efa0, 0x243f670, 0x23552b0, 0x2440120, 0x2363980
and 0x2debd20 in place of six destinations. It receives no credit.
For the first store the only other .text hit with these fields excluded is
0x2d2efa0..0x2d2f50b. It calls 0x2db23f0, 0x243e5f0, 0x23459c0 and
0x2425150 in place of the corresponding account entry, tree removal,
collector and occupied removal. This packet excludes that copy.

## Reproduce

From the repository root with the hydrated target and vendored inputs
on Linux x86-64, run

```sh
p=research/work-items/RE-004-node115-spot-trigger-removal
bash "$p/check.sh" >work/trigger-removal.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2d2f510 --stop-address=0x2d2fa7b artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2d2d020 --stop-address=0x2d2d959 artifacts/node/115/hl-node
```

Pass --generate to check.sh to refresh bodies.bin and census.json.
The retained offline.log gives the tool versions and source hashes.
Both clean builds use rustc 1.95.0, ThinLTO, 256 codegen units,
overflow checks, save-temps and the locked offline manifest. Both
object sets agree. Only the Rust tests run. To register the two
windows through the existing assets shard procedure, run

```sh
python3 -B -c 'import runpy,sys; sys.path.insert(0,sys.argv[1]); import census; runpy.run_path(str(census.views.SIBLING/"register.py"))' "$p"
make catalogue
```

## Results and limitations

The vector patch adapts the prior Rust replay reader to construct
nested base maps and compare the result, both account summaries and
both final state digests. Of 1200 replay vectors, 120 inject a byte 2
in a live Boolean field and are excluded before constructing Rust
values. All 1080 representable cases pass, including 232 trigger
returns, 421 running returns and 427 errors. All 1080 corruptions
of the expected result or a final digest fail. These cases include
empty stores, demotion and promotion boundaries and both map forms.
Malformed live values, panic behavior, indirect linkage and full state
layout remain open.

The 96-byte tree drop delegates at operand +0x57 to a separate
969-byte IntoIter drop. Its two dying_next calls and size arguments
0x4e0 and 0x540 have counterparts inside 0x2470130. The matching sum
of sizes does not establish a function match. These are two separate
symbols and the nested dying_next itself is 958 bytes versus 938 at
0x2442b80. Both clean builds give the same drop.log. To reproduce it,
set $1 to the a or b target directory produced by check.sh and run

```sh
set -eu
d="$1/x86_64-unknown-linux-gnu/release/deps"
objdump --version |head -1
nm -S --radix=d "$d"/view_probe*twap_views*rcgu.o.rcgu.o |grep -E ' T .*17h(50c3b28de1eb676f|5e17f40a96564cee|1d4a5094c575a72e)'
objdump -dr -Mintel "$d"/view_probe*twap_views*rcgu.o.rcgu.o |sed -n '/<.*drop17h50c3b28de1eb676f.*>:/,/^$/p; /<.*drop17h5e17f40a96564cee.*>:/,/^$/p' |grep -E 'R_X86|mov +esi,0x(4e0|540)' |sed 's/[[:space:]]*$//'
objdump -d -Mintel --start-address=0x2470130 --stop-address=0x2470559 artifacts/node/115/hl-node |grep -E 'call +2442b80|mov +esi,0x(4e0|540)' |cut -d'<' -f1 |sed 's/[[:space:]]*$//'
```

The four direct helper differences preclude a closed call graph.
Next test whether compiling the iterator and tree drop together
inlines the iterator and preserves both asset bodies. No
whole-component denominator or identity change is proposed.

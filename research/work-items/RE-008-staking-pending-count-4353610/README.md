# RE-008 #3928 · Which 889-byte pending vote counter handles jail signers?

Staking, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF VAs, reference 0ba90edb25. Both Rust counter extents
remain unmatched. The two builds bind four search helpers to their
respective callers. No new window, denominator or gate credit.

## Observations

The [comparison](comparison.json) records complete FDE bodies, direct
call edges, referenced VAs and the full compiler sections with RELA.
Each counter has 224 instructions, five direct calls and no LSDA.
The following table distinguishes the ring and tree membership tests.
The second and fourth calls in all three counters reach 0x37c7030.

| Incoming call | Counter FDE | Outer step | Ring | Tree |
|---|---|---|---|---|
| 0x368ff9f | [0x4353610, 0x4353989) | 0x37c6bf0 | 0x4552ba0 | 0x35bda30 |
| 0x368c01e | [0x4352850, 0x4352bc9) | 0x37ca060 | 0x4552770 | 0x35bd570 |
| 0x368e91f | [0x4353290, 0x4353609) | 0x37ca060 | 0x45521d0 | 0x35bd940 |

For this target-to-target diagnostic only, skip four bytes at each
of the nine decoded call and RIP displacement offsets 214, 580, 615,
724, 767, 866, 872, 879 and 885. The last two counters then agree
everywhere. Their callees differ. In particular 0x4552260 scales the
ring index by 104, excluding the compact profile model. The first
counter differs from the second at exactly +0xbc, +0xc5 and +0x340.
These encode an outer stride of 64 and value offset 24, versus 48 and
8. This excludes treating the three instances as interchangeable.

At 0x4353703 the status byte at value+32 determines whether the
64-byte pairs are consumed without membership tests. Zero skips
search. A ring hit at 0x4353876 returns zero in RAX. The tree path
at 0x435390e inverts the low tag. Both paths add one for a hit.
At 0x4353677 carry selects all ones. The caller at 0x368ffa4 compares
the count to 2199 and branches above it at 0x368ffaf. See the
[caller location](../RE-001-node115-loc-edge-368ff98/) and the
[profile interpretation](../RE-001-node115-staking-reduction/i3928-profile-count/).

## Inference and Rust comparison

The [probe](probe.rs) models a closed unit digest as tag zero. It
adapts the MIT iterator and Time from RE-008-staking-vote-expiry-4230410
and the completed-digest filter and checked accumulation from
[RE-011-i3917-bridge-signature-trackers](../RE-011-i3917-bridge-signature-trackers/).
The jail instance uses 20-byte keys and 12-byte values, the profile
instance u64 epochs and 32-byte voter keys with unit values. The
second map and unused fields serve as layout stand-ins.

Both totals are 876 bytes against 889. No alignment, padding or
partial comparison is used for credit. Both objects call the outer
step, inner step, ring search, same inner step and tree search in
that order. The direct relocation offsets are 198, 468, 567, 676
and 719. Code generation diverges in status handling and loop layout.
The earlier bridge probe reported 2,395 bytes at 0x4352850.

In each object the last four fields at 853, 859, 866 and 872
correspond to target fields 866, 872, 879 and 885. The checker follows
both PC32 Location references and each nested R_X86_64_64 string
reference. Both 24-byte records, including path length, line and column,
agree with the file before relocation. The two complete paths use the
same rustc revision 59807616e1fa2540724bfbac14d7976d7e4a3860.

| Location VA | RELATIVE path | Rust iterator source | GOT slot | RELATIVE destination |
|---|---|---|---|---|
| 0x6487748 | 0x43dae7 | traits/accum.rs line 204 column 1 | 0x64df520 | 0x1681da0 |
| 0x6487a00 | 0x43bb56 | adapters/filter.rs line 243 column 17 | 0x64df848 | 0x1681e40 |

The corresponding object GOTPCREL symbols identify addition and
subtraction overflow in that order. The unsigned compare at 0x4353940
guards the subtraction path. Swapping the records or shifting either
path by one byte fails. This accounts for the inner count checks
separately from the outer saturating accumulation. The panic helper
bodies and actual reachability of overflow remain open.

Following the compiler's actual search symbols gives four complete
helper matches. Raw and placed byte counts are 439/459 and 459/459
for each ring, 239/243 and 243/243 for the jail tree, and 223/227
and 227/227 for the profile tree. Each GOTPCREL field gets
0x64dfb50 minus the field VA plus addend -4. The slot has a memcmp
GLOB_DAT relocation. No other operands change. The helpers are
shared sysroot code. The [profile ring](../RE-001-node115-staking-reduction/i3928-profile-voter-search/)
also has a standalone comparison.

Tests cover open and done, a missing first-set voter even when
the second set is nonempty, wrapped rings, trees, 0 and 2199–2201
votes and a synthetic saturating sum. The checker rejects a shifted
helper and a bit flip in each placed displacement. The alternate
key width changes the ring body. These checks do not execute #115.
Concrete type identities, helper CFI, the iterator steps, imported
implementation, invalid memory behavior and linked layout remain
open. Next isolate when the optimizer turns the optional digest
reference into a byte test and changes the saturation block order.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, pyelftools
0.33, Capstone 5.0.7 and rustc 1.95.0. No external Rust crates.
Two builds per variant, ThinLTO, 16 codegen units, opt-level 3,
overflow checks on, inline threshold 150 and import limit 75.
[Offline log](offline.log) includes exact lengths and references.

```sh
p=research/work-items/RE-008-staking-pending-count-4353610
python3 -B "$p/compare.py" >work/count-4353610.log
cmp work/count-4353610.log "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x4353610 --stop-address=0x4353989 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x368ff98 --stop-address=0x368ffb5 artifacts/node/115/hl-node
readelf -Wr artifacts/node/115/hl-node | grep 64dfb50
```

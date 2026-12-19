# RE-010 #3925 | Deposit snapshot at 0x3dda220

Vaults, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 8fd44d014f. Does the 48-byte follower model account for both
storage arms, floating-point operations and allocation in the snapshot?

## Evidence

ELF VAs, exclusive ends. The call at 0x44ade1e in 0x44ad9e0..0x44ae31f
reaches 0x3bcc440..0x3bcc5a2. That function calls the vector collector
at 0x3bcc480. It precedes the deposit increment. The earlier
[scalar analysis](../RE-010-i3925-vaults-rebuild-scalar-codegen/)
identified the first product. This replay covers the complete collector,
including the second product and its reserve path.

* In 0x3dda220..0x3dda5ae the compact iterator tests tag 2, advances
  by 72 and selects the value at +24. Both tree fetches at 0x3dda29d
  and 0x3dda483 select the same function as the final follower walk
  at 0x44ae243. Its return computes a key at node+0x218+20*i and a
  value at node+8+48*i. The input's first double supplies the share.
* For the first result, 0x3dda2ab and 0x3dda2af load both inputs.
  The collector saves them separately across malloc at 0x3dda35c.
  After the null check it multiplies at 0x3dda373. In the Rust probe
  the multiply is already at +0x8f. It saves the product across malloc.
  Thus even the ordering on allocation failure differs. This comparison
  assumes no particular floating-point exception environment.
* Later rows use the product at 0x3dda49a before checking capacity.
  At 0x3dda51d the reserve arguments include alignment 8 and size 32.
  The protected interval +608..770 covers the second tree fetch and
  reserve. The landing pad at +872 frees allocated storage if needed
  and resumes unwinding. The probe has the same two protected calls
  and 162-byte interval with start and landing pad both 16 bytes earlier.

## Implementation and comparison

[main.rs](main.rs) projects the sorted follower iterator into account and
amount pairs with a borrowed equity scale. [base.rs](base.rs) adapts
the iterator from [the deposit model](../RE-001-i3925-vaults-deposit-shares-narrow/).
The +36 nonzero word follows the [demotion comparison](../RE-001-i3925-vaults-follower-demotion/).
This read-only traversal alone cannot identify the word or establish a
time type. The extra iterator consumer and aligned reserve user are
compiler context choices. The latter follows the [growth experiment](../RE-010-i3917-bridge-voter-vectors/).
It assigns no large type to a vault.

[records.json](records.json) retains the full target and linked compiler
bytes, link fields, unwind records and residual instructions. Two builds
agree on these four records. The complete ELF files differed. No
whole-image or collector identity is claimed.

| Function | Target bytes | Probe bytes | Raw equal | Equal outside four-byte RELA fields |
|---|---:|---:|---:|---:|
| Vec collector 0x3dda220 | 910 | 894 | unequal lengths | unqualified |
| Follower tree step 0x37c2a90 | 556 | 556 | 540 | 540/540 |
| Reserve 0x43bd910 | 142 | 142 | 132 | 130/130 |
| Finish growth 0x43bd550 | 233 | 233 | 217 | 217/217 |

For the collector, the replay aligns 202 instructions in order. It checks
170 encoded instructions verbatim, compares 24 jumps by mnemonic and
aligned destination, and verifies eight call opcodes and their separate
destinations. It retains and checks all eight target and five probe
residuals including the first multiply, spill changes and alignment NOP.
These counts are diagnostic. There is no padding or truncation to fit.

The three helpers in this same ELF have eleven PC32, PLT32 or GOTPCREL
fields in total. The replay checks the two Rust panic locations, the
unwrap and allocator slots with their dynamic addends, the growth link
and the collector's unwind PLT. It reuses the bridge packet's ELF and
LSDA checks. CIE and FDE instructions agree for the helpers after link
validation. The step FDE has four more trailing zero bytes in the probe.
Its LSDA agrees. The growth routines have no LSDA. For the collector
the CIE agrees, while the FDE, epilogue location and LSDA differ.
No vtable is required by these direct and GOT edges.

## Reproduce

Run from the repository root with Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33 and Rust 1.95.0 (59807616e), on Linux x86-64.
Use fresh build directories and the offline cache for the deposit
harness lockfile. The build uses tikv-jemallocator 0.6.0, checked
overflow, optimization level 3, four codegen units, ThinLTO and retained
link relocations. Only the independently authored Rust tests execute.

~~~sh
set -eu
p=research/work-items/RE-010-i3925-vaults-deposit-snapshot
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" work/v76/a work/v76/b
python3 -B "$p/check.py" work/v76/a work/v76/b >work/v76/actual.log
cmp "$p/offline.log" work/v76/actual.log
python3 -B research/work-items/RE-001-node115-vault-redistribution/verify.py
~~~

The layout and traversal tests cover empty, singleton, wrapped ring
and tree inputs including 11/12, 31/32 and 64/65 rows, and negative,
zero and positive scales. They check the model only. Each replay rejects
11 collector mutations, a bit flip at each of 931 helper byte positions,
11 omitted fields and three truncations. Use --write to refresh the JSON.

All three helpers already have dependency comparisons. No new window,
owner reassignment or gate change. The allocator and panic bodies, caller
identity, original build partition and full vault denominator remain open.
Next isolate why only the first product moves past allocation in the node.

## Enclosing share update at 0x44ad9e0

[build.py](build.py) applies five source changes to a scratch copy of
the earlier deposit harness. It forms the checked total with equity
first, tests the clamped total before conversion, projects values before
summing shares, inlines the hybrid iterator constructor and outlines its
tree step. The earlier probe produced 2546 bytes, 591 instructions,
12 direct calls and seven GOT calls. The new two-build comparison has
2373 bytes against 2367, with 543 instructions and 13 direct plus six
GOT calls on both sides. Only the independently authored fixture tests
above run. Neither deposit caller executable runs.

[caller.json](caller.json) records both bodies and the 19 paired
calls in order. It checks ELF symbols and extents for direct callees,
the unwind PLT and target dynamic addends for the six indirect calls.
Both LSDAs have eight ranges. The two temporary-entry calls lead to
map cleanup. The first consuming step, follower entry and insert lead
to iterator cleanup. Both drops have the same cleanup-on-panic action.
The iterator protection spans +1344..1724 in the node and +1328..1729
in the probe. Eight protected calls agree on role and action.
The LSDA bytes and caller frame programs have no equality claim.

The diagnostic alignment uses Capstone Intel output and Python
SequenceMatcher with autojunk disabled. It retains direct versus GOT
call kind, discards jump and call destinations and replaces RIP-relative
addresses with [rip]. It finds 471 common instructions. The node
branches separately on the 1e-7 floor, while the probe combines its
flag with the finite checks. The stack reservation agrees at 0x168.
The initial spills and handling of the high-bit map tag differ.

| Same caller build | Target bytes | Raw equal | Equal outside RELA |
|---|---:|---:|---:|
| Temporary entry 0x3cd3dd0 | 1103 | 1070 | 1067/1067 |
| Consuming tree step 0x3905690 | 938 | 906 | 906/906 |
| Follower entry 0x3cd3550 | 1119 | 1086 | 1083/1083 |
| Map cleanup 0x44e42a0 | 155 | 147 | 147/147 |
| Iterator cleanup 0x44e46e0 | 90 | 82 | 82/82 |

The five comparisons retain all 30 four-byte compiler fields and
their destinations. Both temporaries use the same consuming tree
step, also called twice from the caller. It is counted once. Each
build rejects 3405 individual byte flips, 30 omitted fields and five
truncations. Earlier foundation and sysroot registrations stand.
Transitive bodies, helper unwind programs and memcmp linkage remain
outside this comparison. The amount and diagnostic boundaries are
stubs. The 354-byte map constructor, 256-byte default and 296-byte
insert compile to 548, 276 and 303 bytes. The caller build emits
a five-byte tree trampoline. The 556-byte step comparison above uses
the separate collector build. No combined executable is implied.

~~~sh
set -eu
p=research/work-items/RE-010-i3925-vaults-deposit-snapshot
python3 -B "$p/build.py" work/v76/e1 work/v76/f1
python3 -B "$p/caller.py" work/v76/e1 work/v76/f1 >work/v76/update.log
cmp "$p/caller.log" work/v76/update.log
python3 -m pytest -q tests/test_vaults_i3925_deposit_shares_narrow_115.py tests/test_vaults_i3925_deposit_output_drop_115.py
~~~

Use absent output paths. The copied deposit workspace supplies the
same pinned compiler, allocator and profile. The build retains linked
relocations. The next caller question is whether the separate floor
branch survives with the actual shared finite-ratio helper inlined.

## Typed deposit map at 0x3bcc440

The [staking comparison](../RE-008-node115-staking-identity-batch-25/)
used a stand-in 80-byte iterator and u64 values. Does the constructor
also fit the actual follower traversal and floating-point multiply?
[map.rs](map.rs) combines the earlier iterator with a stable key sort,
last-value deduplication and a separate inlined sorted-vector constructor.
It builds an rlib with the same allocator and 16 codegen units. This is
a third comparison context, independent of the linked probes above.

The call at 0x44ade1e selects 0x3bcc440. The target tests the vector
length against 2 at 0x3bcc499 and 21 at 0x3bcc53a. It runs the small
insertion sort through 20 elements and uses the indirect sort above
that. After deduplication the comparison at 0x3bcc4bc sends 65 or
more rows to the B-tree. Smaller results shrink the ring buffer.
At 0x3d99807..0x3d99838 the helper compares the first 16 and last
four key bytes. Equal keys cause both 16-byte halves of the 32-byte
rows to swap before advancing the input. The last value survives.
The earlier caller probe uses keep-first deduplication. This distinction
does not affect already unique follower input. Removing the swap from
this build produces a 559-byte constructor without the dedup call.

| Target VA | Extent | Equal before masking | Equal outside RELA |
|---|---:|---:|---:|
| Map constructor 0x3bcc440 | 354 | 326 | 322/322 |
| Dedup 0x3d99730 | 312 | 312 | 312/312 |
| Insertion sort 0x436e0a0 | 257 | 253 | 253/253 |
| Ring shrink 0x4563a70 | 334 | 302 | 302/302 |
| Shrink guard 0x4521cc0 | 137 | 129 | 129/129 |

[amounts.py](amounts.py) follows compiler symbols from the constructor
through the archive, including the insertion sort symbol alias. It
requires each selected STT_FUNC to fill its executable section, checks
the target FDE ranges, and masks only the 19 four-byte PLT32 and
GOTPCREL fields with addend -4. The comparison checks target
destinations, external slot names, dynamic addends and the unwind PLT.
[amounts.json](amounts.json) retains the bytes, fields and unwind
records for both sides. The CIEs and FDE programs agree after checking
the initial PC, CIE, personality and LSDA references. The constructor
object FDE has four extra zero padding bytes. The 28-byte constructor
and 20-byte shrink LSDAs agree exactly. The former protects the shrink
and indirect sort calls with distinct landing pads. The latter protects
the allocation error call. Each build rejects one bit flip at every
one of the 1,394 object byte positions, including the zero RELA fields.

After the snapshot builds, using GNU ar 2.42 and the tools above:

~~~sh
set -eu
p=research/work-items/RE-010-i3925-vaults-deposit-snapshot
bash "$p/build-map.sh" work/v76/a work/v76/b
python3 -B "$p/amounts.py" work/v76/a work/v76/b >work/v76/amounts.json
cmp "$p/amounts.json" work/v76/amounts.json
~~~

The two Rust tests per build check follower scaling, equal keys differing
only in value, keys distinct in the last byte, and the sort and storage
cutovers. These probes cannot establish the original source types.
The same archive still emits 917 bytes for 0x3dda220, 390 for the
384-byte B-tree constructor 0x3883480 and 282 for the 268-byte sort
at 0x36f5260. Allocator and system routines remain unverified here.
No new registration, staking reassignment or duplicate helper credit.

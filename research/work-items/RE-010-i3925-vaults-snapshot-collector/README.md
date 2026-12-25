# RE-010 #3925 | First follower product at 0x3dda373

Vaults, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses with exclusive ends. Base 21e3416e6a.
Can the collector preserve both operands over allocation and reproduce
the complete protected loop? Scope is one FDE, [0x3dda220, 0x3dda5ae).

## Evidence

The call at 0x44ade1e in 0x44ad9e0 reaches 0x3bcc440. Its call at
0x3bcc480 reaches this collector. At 0x44ae243 the final follower
iteration uses the same tree step as the collector. [records.json](records.json)
retains those transfers, both complete comparisons, call fields and unwind records.

The [earlier snapshot](../RE-010-i3925-vaults-deposit-snapshot/) emitted
894 bytes. It multiplied at +143 before allocating. Here the first
share and scale are loaded separately at 0x3dda2ab and 0x3dda2af.
They spill to rsp and rsp+120. Allocation at 0x3dda35c precedes the
null test and the first product at 0x3dda373. Subsequent products at
0x3dda49a precede the capacity check. Following the initial write,
the code transfers 80 bytes of iterator state to the stack.

## Implementation and comparison

[snapshot.rs](snapshot.rs) adapts the MIT snapshot probe. The first
row is removed before requesting max(4, remaining lower bound plus
one) slots with saturating addition. The buffer is a Vec allocation.
Its pointer and actual capacity are saved while the first product
is formed. One slot is initialized before restoring Vec ownership.
The remaining rows use a typed iterator and extend. This is a source
hypothesis. No source identity or original type names are inferred
from the match.

| Field offset | Call destination or GOT resolution |
|---|---|
| 126, 612 | 0x37c2a90 tree step |
| 293, 868 | 0x64df498 to 0x141e264 allocation error |
| 318 | 0x64df480 to 0x6355830 malloc |
| 766 | 0x43bd910 reserve |
| 898 | 0x64df4a0 to 0x635de30 sized free |
| 906 | 0x63f0a50 unwind PLT |

Both clean builds reproduce all 210 instructions outside eight
four-byte PLT32 or GOTPCREL fields. Of 910 bytes, 881 are raw equal
and all 878 outside those fields agree. The replay checks the exact
compiler RELA offsets, target and linked destinations, symbol roles,
slot addends and unwind PLT. One relocation-qualified body, zero raw
matches. The 24-byte LSDA agrees, including the two protected calls
at +611 and +765 in [+608,+770) with landing at +872 and action zero.
The CIE and frame instructions agree after resolving the personality,
frame and LSDA links. The probe FDE has four extra trailing zero bytes.

The control passes the iterator directly to extend without an explicit
IntoIterator conversion. Both forms pass the Rust tests. Both have
910 bytes, eight matching call positions and matching LSDA. Only the
explicit conversion reproduces the copy order. The control has 36
differences outside call fields from +398 through +445. The verifier
rejects it and tests a bit flip at each of 910 probe bytes, removal of
each field and a truncated body. No reordering enters the comparison.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0 (59807616e),
LLVM 22.1.2, Python 3.12.3, pyelftools 0.33 and Capstone 5.0.7.
Use fresh directories and the offline cache for the deposit harness.
Its Cargo.lock SHA-256 is
`d576643d26628841d3878297d85d174c8aa390bfcf11d58d4f7a689430597c43`.
The snapshot base.rs input SHA-256 is
`8042022a6df5136d36c2dc9feb3e99ae9f48e6587175e5ff979f105489590c19`.
Builds use opt-level 3, checked overflow, one binary codegen unit,
ThinLTO and retained link relocations. Only Rust tests execute.

~~~sh
set -eu
q=research/work-items/RE-010-i3925-vaults-snapshot-collector
(cd "$q" && sha256sum -c MANIFEST.sha256)
rustfmt +1.95.0 --edition 2024 --check "$q/snapshot.rs"
mkdir -p work/v152
bash "$q/build.sh" work/v152/one work/v152/two >work/v152/clean.log 2>&1
grep 'test result:' work/v152/clean.log
python3 -B "$q/measure.py" work/v152/one work/v152/two >work/v152/check.json
cmp "$q/records.json" work/v152/check.json
~~~

## Results and limitations

Two tests pass per configuration per build, including empty, singleton,
wrapped deque and tree paths, capacity transitions at 4/5 and lengths
through 128. The complete .text sections agree across builds within
each configuration. [offline.log](offline.log) retains both ELF hashes
and all differing section names. Debug sections and build IDs differ.

The tree step is 540 versus 556 bytes and reserve is 129 versus 142
in this image. Their separate matches in the earlier snapshot do not
close the linked calls here. Allocator and unwinder implementations,
whole data layout and caller identity remain open. No vtable edge was
observed here. The registry assigns this one window to rust-alloc, like the
[adjacent collector](../RE-010-i3917-bridge-voter-vectors/).
The generic Vec collector attribution is inferred from the earlier
SpecFromIterNested comparison and this allocation and extension path.
The compiled symbol here is the independent gather function. The
vaults allocation carries no first-party credit. There is no gate change.

To reproduce registration from the same builds, run
`python3 -B "$q/register.py" work/v152/one work/v152/two` from the
repository root followed by `make catalogue`. The writer verifies
[probe.hex](probe.hex) against the linked collector and rejects overlap.

## Linked constructor

[joined.py](joined.py) applies the first-row strategy in the typed
[deposit amount](../RE-010-i3925-vaults-deposit-amount/) workspace.
It uses the local follower type. The generic constructor converts the
input to the scaled iterator before calling gather. The vaults harness
keeps unsafe code denied except in gather, which uses the same
first-slot initialization as the standalone build.

Reproduce after running the deposit amount builds in fresh k and l
directories. Each joined build copies its source to a new directory.

~~~sh
q=research/work-items/RE-010-i3925-vaults-snapshot-collector
python3 -B "$q/joined.py" --build work/v152/k work/v152/l
python3 -B "$q/joined.py" work/v152/k work/v152/l >work/v152/linked.json
cmp "$q/joined.json" work/v152/linked.json
~~~

With six base and five binary codegen units both linked images have
SHA-256 `2274b43c8f2b1333e8c70db0edd001b5526d646742a5e4685737acb959e12432`.
The caller at probe VA 0x365f0 reaches 0x3ad40, whose first call
reaches 0x36f20. [joined.json](joined.json) checks both FDEs and
their unwind tables. The constructor at 0x3bcc440 has 325/354 raw
equal and all 322 non-field bytes equal. The collector at 0x3dda220
has 879/910 raw equal and all 878 non-field bytes equal. Its frame
needs no padding adjustment in this image. Both bodies have eight
RELA fields. Every single-byte mutation in either body is rejected.
These are repeated addresses with no additional registry entries.

The caller has 19 calls but still measures 2,341 versus 2,367 bytes.
Only its constructor and final tree edges are paired in this replay.
Its tree step is also the one called twice by the collector, 524
versus 556 bytes. Next recover the shared tree step without losing
the collector or changing the caller’s two follower-entry paths.

## One linked snapshot path through 0x37c2a90

The follow-up on base 80c5241e09 uses the same #115 ELF and Rust toolchain.
[fused.py](fused.py) starts from the joined constructor sources above.
It retains the second child iterator consumer and the nonzero time layout
tested in the deposit amount packet. The scaled iterator and gather now
share a Rust module. The binary uses seven codegen units with six in the
base crate. ThinLTO, overflow checks and retained link relocations stay
enabled. References to both constructor functions are passed to black_box
in the harness. These compilation conditions are hypotheses.

Reproduce after the two joined builds above, with fresh with-tree
directories in each output. The command runs only the independent tests.

~~~sh
rustfmt +1.95.0 --edition 2024 --check "$q/scaled.rs"
python3 -B "$q/fused.py" --build work/v152/k work/v152/l
python3 -B "$q/fused.py" work/v152/k work/v152/l >work/v152/fused.json
cmp "$q/fused.json" work/v152/fused.json
~~~

In [fused.json](fused.json), the final linked ELF from both builds has
SHA-256 `0ee50e6cb735e77c3d3d85cc18ca7968b06024c6980c9f7611394e945c769ec9`.
The 19 deposit calls and eight protected destinations/actions still pair.
The constructor reached at 0x44ade1e calls the collector at 0x3bcc480.
Both collector tree calls (+125 and +611) and the final deposit walk
at 0x44ae243 reach a single tree step. The reserve path at +765 also
reaches the matching grow pair. Offsets in the incoming array refer
to the four-byte operands, one byte after these direct call opcodes.

| Target VA | Probe VA | Role | Raw equal / bytes | Fields |
|---|---|---|---:|---:|
| 0x3bcc440 | 0x39590 | amount map | 327/354 | 8 |
| 0x3dda220 | 0x3b280 | scaled vector | 881/910 | 8 |
| 0x37c2a90 | 0x39700 | borrowed tree step | 540/556 | 4 |
| 0x43bd910 | 0x3ceb0 | reserve | 134/142 | 3 |
| 0x43bd550 | 0x3cdc0 | finish growth | 217/233 | 4 |
| 0x3883480 | 0x379e0 | tree constructor | 351/384 | 9 |
| 0x3d79150 | 0x3b110 | vector conversion | 328/358 | 8 |
| 0x358b000 | 0x32c70 | bulk push | 2257/2365 | 27 |

Across all 34 paired helper FDEs, six are raw equal and 28 qualify under
202 four-byte compiler relocations. 13,880/14,647 bytes are raw equal.
All 13,839 bytes outside the fields agree. The linked replay includes both
amount lookups, lazy cells and dispatch tables, both demotion paths and
both cleanup helpers. It reuses the deposit amount verifier for complete
RELA offsets, role and destination checks, byte mutations, missing fields,
truncation, frame instructions and protected calls. It also repeats the
collector allocation, product and LSDA checks. The union with the preceding
amount and collector images remains 57 disjoint helpers and 35,545 bytes.
There is no new registry credit for these repeated bodies.

Without either constructor reference the amount map is 357 bytes and the
fourth call operand shifts from +218 to +224. Retaining only the amount
map reference restores that body but the tree constructor is 394 bytes
with eight calls instead of nine. The verifier checks the first rejected
extent for each control and retains both control bodies. Four Rust tests
pass per build. [scaled.rs](scaled.rs) covers wrapped rings and trees,
empty and singleton inputs, sizes through 128 including 64/65, and exact
product bits with negative, zero and positive scales.

The outer deposit FDE remains 2,325/2,367 bytes. Its two entry functions
measure 1,600/1,103 and 1,609/1,119 bytes, and their default and insert
accessors measure 515/256 and 600/296. Matching linked helpers do not
resolve the mismatched callers, external arithmetic stubs, allocator,
unwind runtime or whole-ELF data placement. No gate changes. Next try
retaining both tree vacancy insertion specializations out of line while
preserving the measured snapshot and child iterator.

## Second host

On 2026-12-22 the builds and every check above were repeated on main
b2524c87ba on another Linux x86-64 host with the same toolchain. All
assertions pass. Its C runtime objects move the linked probe by 16 to 48
bytes in code and up to 544 in data.
The regenerated JSON differs from the retained file only in those probe
addresses, the image digests, raw-equality counts and the raw values inside relocation fields.
So the final cmp holds only on the original host.

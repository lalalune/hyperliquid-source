# RE-009 #3910 · How does a vacant tracking entry acquire its initial value?

Storage, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference ea08a19031. Bounded static comparison of the three lookups left
external in the [LtHash stores](../RE-009-i3923-abci-lthash-stores/).
All addresses are ELF VAs. No new registry rows or gate changes.

## Evidence

| Kind | Store call | Lookup range, exclusive end | Key builder | Insert | Leaf bytes | Value base |
| --- | --- | --- | --- | --- | ---: | ---: |
| Account | 0x3d49c0d | 0x3704e80..0x3705487 | 0x3d48020 | 0x34d3040 | 408 | 0 |
| Contract | 0x3d48c8e | 0x3704880..0x3704e73 | 0x3d47ec0 | 0x34d9510 | 544 | 352 |
| Slot | 0x3d49419 | 0x3704210..0x3704873 | 0x3d47d20 | 0x34c7610 | 808 | 0 |

[records.json](records.json) retains each complete FDE-bounded body, direct
destinations, RIP targets and dynamic bindings, FDE bytes, LSDA call-site
table, rebuilt STT_FUNC bytes and original RELA fields. The three bodies
all decode through the end. The zero first word routes directly to the
occupied case at 0x37051ef, 0x3704bdc or 0x37045bc. These compute
node + value base + 16 times index. The contract case adds 0x160 at
0x3704d4d and stores the two value words at 0x3704d32 and 0x3704d3a.
That accommodates eleven 32-byte keys before the values. The slot and
account cases instead put keys at +184 after eleven 16-byte values and
the parent pointer. The leaf length offsets are +406, +538 and +802.

On the vacant path each function constructs a raw DB iterator, builds a
key twice with a two-vector concatenation at 0x3d9e820 after the first
build, and seeks before computing the second key. For example, the account
calls are 0x3704f7b, 0x3704fad, 0x3704fdf via slot 0x64e5bb0, and
0x370501d. There are two references to iter_valid, one to iter_key, one
to iter_next and no direct iter_value or status site in the loop. The
Rust probe uses a second empty vector. A nonmatching prefix, shorter
key, invalid iterator or null key ends the loop. An exact hit sets flags.
A longer key sharing the prefix still advances the saturating count.

At 0x3705116, 0x3704b06 and 0x37044e6 the first exact hit continues if
unsigned (kind − 5) is below 24, or if bit kind in 5 is set. The other
branch drops the iterator via 0x36d4280, selects tag 1 and bypasses the
increment. For example 0x370515f..0x370516f jumps to 0x3705266. On
ordinary exit the two flag bytes are combined. Only a count above 5,000
forces the cell at 0x64f01c0 and takes the elapsed-time path via 0x5c842e0
and 0x5c84210. No exact hit selects tag 0. Otherwise the final bit tests
use 0x1fffe5 for tag 2 and 0x1fe00000 for tag 0 with tag 1 as fallback.

## Inference

[rule.rs](rule.rs) models the first word as a tag and the next as a
count when meaningful. For the 29 [DbKind](../../../src/node115-db/src/db_hub.rs)
ordinals this gives the following predictions on a sequence beginning
with an exact key. The Rust tests compare the enum match to the native
mask arithmetic at every ordinal.

| Ordinals | Initial result | Consequence |
| --- | --- | --- |
| 1, 3, 4 | Fixed (1) | Stop before counting the exact key |
| 0, 2, 5 through 20 | Counting (2) | Include the exact key and trailing prefix matches |
| 21 through 28 | Empty (0) | Scan can count rows even though the tag discards that count |

The names and the two flag meanings are inferred. The probe keeps the
two booleans distinct to represent the observed writes and final AND.
A tag 2 explains the zero increment in the store. The table's tracking
guard must already have passed. The [hub constructors](../RE-009-node115-db-hub-table-constructor/)
normally disable tracking for 26 through 28. These static branches do
not establish that a freshly constructed EVM table takes this path.

## Reproduce

From the root on Linux x86-64 with rustc 1.95.0 (59807616e), GNU ar
and nm 2.42, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, libclang
and cached crates. [build.sh](build.sh) uses the locked table-delete
probe and its bindings-only patch. No node, DB or visor execution.
Only the independent pure rule tests run. The static libraries use
rocksdb 0.21.0, tikv-jemallocator 0.6.0 and alloy-primitives 1.7.3.
The original capture added --write to compare.py.

```sh
set -eu
p=research/work-items/RE-009-i3910-vacant-scan
(cd "$p" && sha256sum -c MANIFEST.sha256)
for i in h i; do
    bash "$p/build.sh" work/em75$i
    python3 -B "$p/compare.py" work/em75$i >work/em75$i.replay
    cmp "$p/offline.log" work/em75$i.replay
done
```

## Comparison and limits

Two clean builds reproduced [offline.log](offline.log). Tests cover
suffix-only, exact, extra suffix, 5,000 versus 5,001 and u64 saturation.
The static check rejects 18 single-bit changes to threshold, allocation,
mask or first-hit instructions. A first attempt at opt-level 3 split
the loop into multiple key reads. Disabling loop unswitching and jump
tables in the final 16-CGU ThinLTO probes recovers the single key read,
two final masks, allocation sizes, length offsets and value layouts.
These are experimental flags. They do not identify the original profile.

All three complete or_insert_with bodies still differ in length, with
1,558/1,543, 1,556/1,523 and 1,672/1,635 compiled/native bytes. No mask
or aligned score for these. The initial key copies, first-hit branches,
cleanup block placement, unwind and helper linkage remain open. All
three source LSDAs have a 74-byte call-site table versus 85 in #115.
The already registered key helpers compare at 291/347, 288/345 and
358/411 raw, or 287/287, 285/285 and 355/355 outside nonoverlapping
four-byte PLT32/GOTPCREL fields with addend −4. The symbol-to-address
placements reproduce all three complete key bodies. The compiler names
_rjem_malloc and _rjem_sdallocx are bound to the observed allocation
slots. Each 28-byte key LSDA and the key CFI agree, allowing four extra
trailing DW_CFA_nop bytes on the slot object. The CIE and recursive
linkage remain open. Building the slot suffix inside the key function
instead of using a borrowed bytes method exchanges r12 and r13 around
allocation and shifts the fourth field. That 411-byte control has 82
unmasked differences. See also the earlier [EVM key comparisons](../RE-015-node115-evm-db-table-helpers/).
No double counting. The exact
initializer, meaning of fixed-state payloads and error handling beyond
the loop remain open. Next isolate the early iterator release in its
own generic scan and retest the first-hit branch and LSDA.

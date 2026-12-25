# RE-010 · #3917 · Which rows survive the first call of each statistics twin?

Both twins **keep the listed members** in the deque and tree forms of the
statistics map. The same Rust predicate explains both calls. The inverse
predicate produces an identical unlinked wrapper but fails in both callees.

Component `bridge`, lalalune/hyperliquid-source issue #3917. Linux x86-64
node #115 only, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Original source and reference base `4bd2781f0f5c0b39d2a719a14629b924f7257042`.
New MIT probe and evidence confined to this packet. All code ranges below
are half-open ELF VAs in `.text`. Subtract 0x1000 for file offsets.

## Evidence

Change types: non-ui

Proof of change: [Four replacement candidates](candidates.json) improve
3,576/3,628 equal bytes in existing registry comparisons to **3,628/3,628**
after placement. The three bridge windows gain 28 equal bytes over 2,923.
The fourth gains 24 over 705 and keeps its existing foundation allocation
and rust-alloc dependency tag. No new interval, owner change or gate.
[placed.bin](placed.bin) contains only their placed compiler sections.

| FDE | Unplaced equal | Equal outside RELA | Prior equal | Placed equal |
|---|---:|---:|---:|---:|
| 0x4de2a50..0x4de2df9 | 915 | 909/909 | 931 | 937/937 |
| 0x4de15e0..0x4de1989 | 915 | 909/909 | 931 | 937/937 |
| 0x57f1080..0x57f1499 | 1,033 | 1,029/1,029 | 1,033 | 1,049/1,049 |
| 0x5b739c0..0x5b73c81 | 657 | 649/649 | 681 | 705/705 |

Test results: [validation.log](validation.log) records two identical builds
per configuration, ordinary and optimized Python replays, 18 interpreted
states, six semantic changes detected, and a separate live overlap check.
[records.json](records.json) retains unplaced bytes, complete field lists
in offset/kind/addend/symbol order, destinations, object and body hashes,
differences, CIE addresses, raw FDEs, exception tables and state traces.

Runtime logs: The same log covers the offline comparison and execution of
the independent Rust trace. Only the repository interpreter reads the
captured instructions for behavior. No captured process was launched.

## Why the first call matters

[Wave 5](../RE-011-i3917-bridge-fde-wave5/) labels 0x4de2a50 as keeping
unlisted keys. Its two unresolved fields are precisely the predicate calls.
[Wave 1](../RE-011-i3917-bridge-fde-wave1/) labels 0x514e940 similarly,
although both of its Rust closures call `active.contains(k)`.
[The deque study](../RE-001-i3917-bridge-retain-predicates/) already models
0x57f1080 as keeping listed keys. [Stats emulation](../RE-011-i3917-bridge-stats-emulation-115/)
hooks pruning. [The deposit sequence](../RE-011-node115-i3917-a/) uses
a fixed electorate. [Pair A](../RE-010-node115-i3917-pair-a/) follows event
removal after a pop and [pair B](../RE-010-node115-i3917-pair-b/) covers
withdrawal unwind metadata. This comparison resolves the actual predicates
and demotion on a populated map before the first pop.

Both entries load RSI from [RDX] and add 0x180 to RDI before the first
call. The two closed PLT32 fields in each retain wrapper are +147 and +551.

| Entry | First call → retain | Deque call → retain_mut | Tree call → ExtractIf::next |
|---|---|---|---|
| 0x5afedf0 | 0x5afee24 → 0x4de2a50 | 0x4de2ae2 → 0x57f1080 | 0x4de2c76 → 0x514e940 |
| 0x5aff7c0 | 0x5aff7f4 → 0x4de15e0 | 0x4de1672 → 0x57f1080 | 0x4de1806 → 0x514ec40 |

A 20-byte equality at 0x514ea67 or 0x514ed67 advances the cursor. An
unsuccessful search reaches the length decrement at 0x514ebaa or
0x514eeaa and removal through 0x4d33d30. The deque compares through
the same memcmp slot. The tree length tests at 0x4de2c8c and 0x4de181c
select conversion below 32. Both entries then call 0x57f2610, at
0x5afee51 and 0x5aff821 respectively.

## Rust and placement

[probe.rs](probe.rs) specializes the existing
[SmallMap](../../../src/bridge/src/small_map.rs) with a 20-byte key
and a 32-byte value representing two counters and a three-word date
plus padding. Two named entry thunks select the positive and inverse
closures. The verifier follows each thunk's own RELA, then follows the
wrapper's symbols across codegen units. Both 937-byte wrappers agree
before placement. The inverse closure's deque and tree sections are
1,034 and 764 bytes, versus the observed 1,049 and 760. No truncation.
The two successful tree copies are indistinguishable by predicate. Their
assignment uses the actual caller displacements. This is conditional
placement at known addresses. Swapping these valid targets fails both
wrapper comparisons.

All text fields are four-byte PC32, PLT32 or GOTPCREL with addend −4.
Only those fields are excluded from fixed-byte counts. Replay writes
`destination - 4 - (start + offset)` into the compiler's zero placeholders.
It reproduces each old source before completing its pending fields,
checks every decoded reference and compares every placed byte with no masks.

* The deque's five fields use memcmp GLOB_DAT 0x64dfb50 twice, the assertion
  and Location referenced by 0x57f0fd9 and 0x57f0fe0, and the panic slot
  0x64df730. The verifier checks the compiled string, Location and file
  pointer against vec_deque/mod.rs line 971 column 9.
* The converter's six pending PLT32s use 0x51df810 at offsets 279, 439,
  550, 599 and 679 and reserve 0x5963a10 at 508. The latter's 142-byte
  registered image is exact. The probe also agrees outside its three
  RELA fields. The wrappers use both conversion and iterator cleanup
  twice. Other slots derive from ELF RELATIVE records and registered
  function images, with _Unwind_Resume from .rela.plt.
* The 16-unit build produces the four proposed bodies and a 958-byte
  iterator variant. With two units the same iterator symbol family
  gives 938/938 placed at 0x51df810. Its Locations come from 0x51dc7fc
  and 0x51dc80b. The two-unit conversion body differs. Both variants
  remain in the records. No single build configuration matches the
  entire call graph.
* Supporting comparisons at 0x514e940, 0x514ec40, 0x4d33d30 and 0x51df810
  already have exact entries. Their bytes earn no credit here. Across
  eight bodies, 6,681 fixed-byte mutations, 47 omissions, 94 redirects,
  shifted starts and truncations all fail. The two 32-byte wrapper
  exception tables and the 64-byte converter and 20-byte iterator tables
  agree without masking. No full call-frame identity claim.

## Behavioral check

[trace.py](trace.py) uses tools/x86_115.py on synthetic Bridge2 images.
No prune or pop hook is installed. The queue is empty. Only memory
comparison, copying, allocation and release are modeled. Keys differ in
the last byte. Compare ordered keys, both counters, all three date words
and storage form. Also check adjacent state and track release sizes.
The flat fixture wraps at capacity nine. Tree cases include one leaf
and four leaves with three interior keys. At 31 survivors, 1,736 bytes
are allocated and four 584-byte leaves plus the 680-byte root are
released. At 32 the tree remains intact. In-memory branch changes at
0x57f12d7 and the tree equality sites change the survivors. Raising the
threshold to 33 changes only the form at 32. These are interpreter controls.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0 (59807616e,
LLVM 22.1.2), Python 3.14.10, Capstone 5.0.7 and pyelftools 0.33.
No Cargo graph. [verify.py](verify.py) runs rustc serially with edition
2021, opt-level 3, overflow checks, ThinLTO and 16 then 2 codegen units.
The object-only builds use the existing [allocator declarations](../RE-010-i3917-bridge-rebuild-word-collector/allocator.rs).
The trace uses `--cfg trace` and the system allocator. No network.

```sh
set -e
p=research/work-items/RE-010-node115-i3917-step2-a
w=work/i3917-step2-a
mkdir -p "$w"
export TMPDIR="$PWD/$w"
sha256sum artifacts/node/115/hl-node
rustc +1.95.0 -vV
rustfmt +1.95.0 --edition 2021 --check --config skip_children=true "$p/probe.rs"
python3 -Bu "$p/verify.py"
python3 -BOu "$p/verify.py"
python3 -B "$p/verify.py" --live
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[baseline.json](baseline.json) selects 19 original registry records.
The original index had 1,224 shards plus inline rows and 338 aligned
bridge windows. The separate live check at
`153f76d715f41bfd283725a1f906b1842fc33dbb` found 1,243 shards and 349
aligned bridge windows. Both checks found these four still partial
and no overlap with either parent. Deterministic replay uses the
historical source slices and evidence pointers. No checkout revision
check or live registry dependency. Repository-wide checks belong to
the coordinator. No external PR query, submission or registry edits.

## Remaining scope

The parent functions still lack complete compiled comparisons. Their
2,509-byte extents each remain outside the candidates. The fixtures
exclude nonempty queues, rebalancing underflow, allocator internals
and panic execution. Original names, concrete value types, linker
ordering, transitive data and whole-component identity remain open.
Next isolate the merged signer iterator lengths in the
[partial stats reconstruction](../RE-001-i3917-bridge-stats-twins-partial/).

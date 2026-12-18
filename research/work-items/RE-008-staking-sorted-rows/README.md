# RE-008 #3928 · Sorted withdrawal and delegation rows

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison on source base b3cb0dcbab. Which constructors do the
CStaking map readers call after decoding their rows? Both are shared
foundation L1Map candidates. Neither is a complete byte match.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0 (59807616e),
cargo 1.95.0, Python 3.12.3, pyelftools 0.33 and Capstone 5.0.7.
Use fresh names under work. Only compiler output and static ELF reads
are needed. The linker is disabled and no captured code runs.

```sh
p=research/work-items/RE-008-staking-sorted-rows
for i in a b control; do bash "$p/build.sh" rows26-$i "$i"; done
python3 -B "$p/verify.py" work/rows26-{a,b,control} > work/rows26-replay
cmp "$p/offline.log" work/rows26-replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

For regeneration add `--write` to the Python command. To register only
the two unequal extents use `python3 -B "$p/register.py"` then
`make catalogue`. The script checks the hashes of the node115-base
map source and the locked node115-risk-outcome-rmp dependency graph used
for tikv-jemallocator. The types rlib instantiates the same constructors
to share driftsort_main. The probe uses ThinLTO, 16 CGUs, opt-level 3,
overflow checks and v0 symbols. The control compiles the unmodified map.
The two comparison builds change just the adjacent-key check to
array_windows as in RE-001-node115-alt-l1map-bulk. This is a probe of
compiler output. No production crate has changed.

## Observations

All addresses below are ELF VAs. The verifier decodes each E8 from its
enclosing FDE. Raw calls, checks, constructor diagnostics, helper fields
and hashes are in census.json. Whole STT_FUNC bodies are packed in
bodies.bin and helpers.bin by their recorded offsets.

| Reader | Decoded path from 0x182ac30, site → callee | Constructor [start,end) | FDE |
|---|---|---|---|
| Withdrawal queue | 0x182b9a5 → 0x1b9b820, 0x1b9b9d6 → 0x1962530, 0x1962665 → 0x27975b0, 0x279775c → 0x2d9e2f0 | 0x2d9e2f0..0x2d9e48f | 0x11a0f78 |
| Nested delegations | 0x182b7ab → 0x1ad4790, 0x1ad4b30 → 0x1bbbce0, 0x1bbbe15 → 0x27b20f0, 0x27b2346 → 0x2da69a0 | 0x2da69a0..0x2da6beb | 0x11a24bc |

The CStaking field assignments come from RE-008-staking-cstaking-map.
Both constructors branch around sorting for lengths 0 and 1. Lengths
2 through 20 use insertion sort. At 21 the sort goes through 0x64e81b0
or 0x64e8408. For distinct keys, 64 rows still take the VecDeque path
and 65 take the BTreeMap path. The duplicate exit writes 2^63 + 1.
These boundaries follow from the unsigned comparisons and branches,
without runtime fixtures.

* Queue rows advance 40 bytes. At +0xca, +0xd1 and +0xd9 comparisons
  of adjacent date and clock words all have to agree for rejection.
  The vector destructor at 0x2328e00 scales allocation counts by 32.
* Delegation rows advance 56 bytes. The vectorized key comparison
  at +0x56 and +0x68 uses 16 bytes and four more. On rejection,
  +0xc8 negates the inner capacity. Overflow selects tree destruction
  and zero skips release. A small allocation uses 48 bytes per inner row.

## Implementation and comparison

The Rust layout inference uses a 12-byte date and clock key and
Vec of 32-byte withdrawals, or a 20-byte account and an inner L1Map
of accounts to three words. Field names, signedness and application
semantics cannot be recovered from these widths alone.

| Body | Target | Two builds | windows(2) control | Direct Rust helpers equal outside fields |
|---|---:|---:|---:|---:|
| Queue | 415 | 453 | 459 | 6/6 |
| Delegations | 587 | 589 | 589 | 5/7 |

Neither unequal extent receives an aligned score. For diagnostics only,
SequenceMatcher on decoded instructions suppresses branch destinations,
E8 targets and RIP displacements. The queue then has one insertion of
11 instructions at source +0x18d, a further allocation release and
unwind path. The control also diverges in the scan. For delegations
the first difference is the stack operand at +0x1c. At +0x7c the
candidate spills r14 and keeps the niche in rbp. It later compares
against that register instead of branching on overflow. The control
has the same length but different code.

For each constructor the verifier pairs direct Rust calls in order,
excluding _Unwind_Resume. It then follows defined helper relocations
two more levels inside the lane, stopping at differences and counting
each target VA once. These are contextual tests of existing registrations.
Among 31 helper VAs, 28 agree outside 161 four-byte ELF relocation fields
(addend -4). Among these 28, 8,003 of 8,626 bytes agree raw, all 7,982
unmasked bytes agree and only 0x26c83c0 agrees raw throughout. This
includes the queue bulk push at 0x1d43390, 2,210 raw bytes of 2,341.
Each positive helper also passes FDE and LSDA comparison where present.
At 0x25013a0 the compiler FDE ends with four extra DW_CFA_nop bytes.
Removing each individual mask, truncating a body or flipping its first
byte rejects that comparison.

## Gaps

The nested bulk push at 0x1d020b0 measures 2,342 versus 2,375.
Tree drop 0x2470ac0 and row drop 0x2303500 differ despite equal sizes
of 845 and 44. Recorded helper destinations are observations from the
target. They do not prove independent link placement, transitive data,
GOT bindings, CIE personalities or vtable closure. Sort pointees outside
the lane are references only. Other CGU copies and alternative layouts
receive no credit. No staking gate or component denominator changes.
Next isolate whether the withdrawal Vec destructor can remain out of
line with its no-unwind property visible to the constructor.

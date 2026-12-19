# RE-005 #3912 · Paired limits in vote_global

Component action-wire. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Can a single Rust build reproduce the two outstanding paired setters
and the eight nearby scalar setters with their different loop shapes?
The [previous experiment](../RE-010-i3912-vote-global-number-parsers/)
reported a match only with runtime unrolling disabled, inconsistent
with the scalar setters. This build retains runtime unrolling.

## Reproduce

From repository root at b2dafff86a plus this packet. Linux x86-64,
rustc and Cargo 1.95.0, Python 3.12.3, pyelftools 0.33, Capstone 5.0.7, binutils 2.42.
Static only. Each build requires a fresh output directory. No node,
visor or compiled application is executed.

```sh
p=research/work-items/RE-005-i3912-vote-limit-pair
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" work/pclean81a
bash "$p/build.sh" work/pclean81b
python3 -B "$p/census.py" work/pclean81a work/pclean81b >work/replay81.log
diff -u "$p/offline.log" work/replay81.log
python3 -B "$p/parents.py" >work/parents81.log
diff -u "$p/parents.log" work/parents81.log
python3 -B -m unittest tests.test_vote_global_number_parsers_115
python3 -B research/work-items/RE-010-i3924-action-dispatch-perp-dex-limits-wave3/verify.py
```

The [RE-010 scalar packet](../RE-010-i3924-action-dispatch-perp-dex-limits-wave3/)
supplies its MIT app, layout projections, external lookup stand-in,
Cargo.lock and relocation witnesses. build.sh adds pair.rs and two
function roots in the disposable copy. Release uses opt-level 3,
overflow checks, ThinLTO, 16 codegen units, tikv-jemallocator 0.6.0.
The app is compiled three times with saved objects. Use `--record`
to regenerate bodies.bin and census.json and `--register` separately
to upsert just the pair into fp-action-wire. Follow with `make catalogue`
and `make verify catalogue-check`.

## Evidence

All addresses are ELF VAs. The [ownership review](../RE-010-node115-action-dispatch-owner-corrections/)
identifies these as leads beside the scalar setter family. Each parent
passes the result area at stack +32, selector at stack +304 and exchange
from r13. Each tests the result against 418 immediately after the call.

| Parent FDE | Call | Paired setter FDE, end exclusive | Vector | Global pair |
|---|---|---|---|---|
| 0x538cd30 | 0x539597c | 0x53a3370..0x53a3577 | +0x7c0 | +0x41c0 |
| 0x5397b50 | 0x53a079c | 0x53a43c0..0x53a45c7 | +0x1330 | +0x4d30 |

At setter +0x24 the negation overflows for the absent selector
(0x8000000000000000). That path stores rcx and r8 globally before
checking the vector length. The loop skips rows whose +0x378 word
equals that sentinel. At +0x7a..+0xa8 it takes independent unsigned
maxima with row +0x488 and +0x490. The stride is 0x510. A present
selector instead tests the byte length against 101 at +0xb2. Length
100 continues to lookup, 101 returns 0x158. A failed lookup propagates
its error. On success a sentinel at row +0x378 yields 0x156, otherwise
+0x1ad writes both input values directly, even if smaller. The success
tag is 0x1a2. The names and interpretation as optional DEX names and
paired limits are inferred from the scalar family and lookup witness.
The units and business meanings of the two words remain open.

### Wire fields and caller checks

[parents.log](parents.log) follows vote word 84 through three tables.
Subtracting 20 selects entry 64. Table 0x92359c in the writer at
0x53bf840 selects 0x53c0ac0, which passes VoteGlobalAction, index
64 and the two bytes `qq`. It writes `d` from +8, `t` from +32 and
`u` from +40. Tables 0x92246c and 0x9226b4 in the two executors
select 0x538e24b and 0x539906b respectively. The same layout
supplies the selector and rcx/r8. Both inputs must be strictly below
0xccccccccccccccc. The exchange byte at +0xb9a or +0x170a then
selects the following inclusive lower bounds.

| Exchange byte | Minimum t | Minimum u | Additional condition |
|---|---:|---:|---|
| 2 | 0 | 0 | u ≥ 2 × t |
| Other | 100,000,000,000 | 1,000,000,000,000 | u ≥ 5 × t |

The unsigned ceiling keeps both products in range. Failure writes
0x154. The two upper-bound branches also store the rejected word at
result +8. The success paths at 0x5395950 and 0x53a0770 pack the
three selector words and call the setters. These are observations
about the caller blocks. They are excluded from compiled byte counts.

## Implementation and comparison

| App partial unroll threshold | Paired bytes each | Scalar bytes each |
|---|---:|---:|
| Compiler default | 714 | 605 |
| 16 | 519 | 445 |
| 24 | 519 | 605 |

Threshold 24 is a reconstruction setting. It reproduces both shapes
and all eight independent scalar bodies after relocation in one build.
The controls compare extents and preserve object body hashes. The
threshold and the extra wrapper keeping the inner Rust calling convention
are hypotheses about code generation. Original build flags remain unknown.

Both clean builds reproduce the two distinct 519-byte STT_FUNC bodies
and all recorded metrics. bodies.bin contains the unchanged objects'
function bytes. Neither function is raw-equal. Each has 495 raw-equal
bytes, 495/495 equal outside six four-byte fields and 519/519 equal
after independent resolution. At +199, +425, +460 and +507 the
GOTPCREL fields resolve to 0x64df4a0 (sdallocx, 0x635de30). At +255
the GOT slot 0x64e6c18 points to the registered lookup at 0x446b070.
The PLT32 field at +515 resolves to _Unwind_Resume at 0x63f0a50.
All addends are -4. No vtable or other data relocation occurs.
The checker rejects a layout swap at ten fixed bytes and an XOR of one
at every byte including all displacements. Each function has 24 equal
CFI rows and a raw-equal 16-byte LSDA with two call-site entries.
See offline.log and census.json for the complete comparison.

## Results and limitations

Two new relocation-qualified windows, 1,038 bytes. Scalar witnesses
receive no new credit. The lookup body, allocator, runtime, full error
layout and parent execution are outside the comparison. In particular
the test harness lookup models the call ABI only. No full component
denominator, linked program equivalence or gate change. Next check
which later exchange readers consume the two limits separately.

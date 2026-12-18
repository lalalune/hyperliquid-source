# RE-002 #11387 #3929 · Which rayon-core reproduces four StackJob completions?

Foundation / vendored-crates, Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 70cb1c7e80. Static analysis only. The
[20-byte list completion](../RE-002-rayon-list-complete) has callers
0x29fbe00 and 0x29fa380. Following their Rayon jobs and two analogous
jobs distinguishes rayon-core 1.12.1 from 1.13.0 with Rayon 1.10.0 fixed.

## Evidence

Unrebased ELF VAs with exclusive ends. [jobs.py](jobs.py) checks each
LEA at an instruction boundary inside a decoded caller FDE. Each job
calls the indicated bridge at +90 (20-byte rows) or +100 (others).
[records.json](records.json) records FDEs, instruction offsets, object
symbols, all fields, destinations, locations, helper comparisons and
both builds. [bodies.bin](bodies.bin) holds twelve complete unlinked
STT_FUNCs from the post-ThinLTO objects.

| Target FDE | Job pointer site(s) | Bridge | Row bytes | Raw equal | Fixed equal |
|---|---|---|---:|---:|---:|
| 0x2a15850..0x2a15b39 | 0x2955a23 | 0x29fbe00 | 20 | 673/745 | 673/673 |
| 0x2a18220..0x2a18509 | 0x2951693 | 0x29fa380 | 20 | 673/745 | 673/673 |
| 0x3718a90..0x3718d85 | 0x35cc03f, 0x3b89de2 | 0x3ebe180 | 56 | 686/757 | 685/685 |
| 0x3722560..0x3722855 | 0x35c6caf, 0x3b84e02 | 0x3ec09f0 | 32 | 686/757 | 685/685 |

The old 745-byte candidate freed capacity times 96. The target SHL
and LEA at +298 and +302 compute capacity times 20. The old 757-byte
candidate used a different argument order and a 16-byte stride. Both
targets push r11, r10, rax and scale by 56 or 32 at +314. The probe
uses a parallel filter_map over pairs of references, or a filter then
map over 152-byte and 112-byte rows. These are layout representatives.
In the first bridge, 0x29fbe9d loads the second reference and the next
two instructions combine words at +56 and +80. The accepted path copies
20 bytes from the first reference. Both 20-byte bridges call 0x229b890
at +312.

## Inline execution

The same build also resolves the two remaining run_inline candidates.
For the 56-byte result, 0x35cbf40+881 and 0x3b89ce0+902 call
0x35c5f60..0x35c60d8. For the 32-byte result, 0x35c6bb0+881 and
0x3b84d00+902 call 0x35c5010..0x35c5188. Each inline function calls
its job's bridge at +77, then has an exceptional edge at +357 to
0x36d8a40 or 0x36d64e0 respectively. The linked probe retains the
same call relationships between symbols. Both 298-byte cleanup bodies
qualify. Both versions produce 330/376 raw and 328/328 fixed per inline
function, with 12 PLT32/GOTPCREL/PC32 fields, equal CFI after trailing
zero padding and 48 matching LSDA bytes each. Swapping the inline
bodies fails at +169, +172 and +180 through +182. Only the 1.12.1
build supplies registry rows. The prior candidates miss nine and
five fixed bytes respectively.

## Dependency comparison

The locked control changes only rayon-core from 1.12.1 to 1.13.0.
All four 1.12.1 bodies qualify (2,718/3,004 raw, 2,716/2,716 fixed).
1.13.0 emits 753, 753, 765 and 765 bytes. The difference includes the
SpinLatch cross-registry path. In the shorter 745-byte build the registry
load at +410 precedes a comparison at +417. The control tests at +410
and loads separately on both branches. The wake call moves from +464
to +472. This is consistent with the change in SpinLatch::set in
rayon-core/src/latch.rs. It is evidence for 1.12.1 among these builds.
It does not exclude other releases, features, forks or compiler contexts.

* Each version retains four separate linked jobs, four bridge addresses
  and corresponding job pointer references. The two 745-byte objects are
  equal before relocation. Their assignment by bridge size is a convention.
  Their two target bridges are each 1,079 bytes. The probe has 727 and
  743 bytes. Its shared 245-byte completion qualifies. The other bridges
  have 915 versus 618 and 883 versus 768 bytes. No bridge credit.
* Both versions reproduce the four 1,278/1,222-byte parents of the larger
  jobs and the 377-byte wake helper at 0x5bc0de0. Those functions alone
  cannot resolve the version. The smaller jobs' two 1,618-byte parents
  have only 1,250 bytes in the probe. No parent or helper registration.
* Each execute body has 18 four-byte fields (PC32, PLT32, GOTPCREL and TPOFF32).
  No instruction relaxations. The two LOCAL_PANIC_COUNT displacements
  are -1120 and -1112. A changed TLS field passes a masked comparison
  but fails the separate displacement check. Removing the first field,
  shifting the target one byte or flipping the first bit fails. CFI agrees
  after stripping trailing zero padding. All four 64-byte LSDAs agree
  from their target pointers.
* Target Locations 0x64450e8/0x646a318 select job.rs line 119 column 46.
  0x64440b0/0x6468de8 select iter/plumbing/mod.rs line 427 column 25.
  Both builds agree on suffix, line and column. Full paths and lengths
  differ. Exact types, all bridge bodies, remaining helper destinations,
  TLS object identity, CIE, LSDA boundaries and final placement remain
  open. No gate change. Next isolate registry::in_worker inlining at
  0x29fbe00 and 0x29fa380 while retaining distinct StackJobs.

## Reproduce

Use fresh work/i28stack-a and -b, cached crates and the tools in
[offline.log](offline.log). [build.sh](build.sh) uses the prior
[probe manifests and lock](../RE-002-rayon-list-complete/probe), replacing
only the two entry files for the positive build. Both variants use
rustc 1.95.0, ThinLTO, opt-level 3, overflow checks, 16 CGUs,
save-temps and five jobs. The script compiles in two target directories
without executing either program. Replay checks stored jobs against #115.

```sh
p=research/work-items/RE-002-rayon-stack-strides
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/jobs.py" --replay
bash "$p/build.sh"
rustc +1.95.0 -Vv
cargo +1.95.0 -V
python3 -c 'import sys,capstone,elftools;print(sys.version.split()[0],capstone.__version__,elftools.__version__)'
python3 "$p/jobs.py"
python3 "$p/register.py"
python3 -m unittest tests.test_audit_i3929_harness_same_extent_census_115 tests.test_audit_i3929_harness_same_extent_wave2_115
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

Regenerate via jobs.py --write, register.py --apply and make catalogue.

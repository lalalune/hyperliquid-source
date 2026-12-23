# RE-010 #3924 display-name dispatch, exception cleanup and entry comparisons

The comparison reported at `0x2c76380` **did have 38 differences outside
relocation fields** at the issue revision. Rebuilding the newer Rust source
with the same options removes all 38. The same build produces the tree iterator
that the core calls. The three cores and two distinct iterators match the
target after placement, including their call-frame and exception records.

- Component `action-dispatch`, Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Issue revision `41d62ae80725989024468be4a5444021ee454364`. Comparison
  revision `979e2fa219541d989738686f494d3d5c00d0d557`. All addresses are
  unrebased ELF virtual addresses. Interval ends are exclusive.
- This independently checks [the Rust display core](../RE-010-node115-m-action-dispatch-a/display.rs)
  and extends the comparison to its cursor, panic locations and unwind data.
  It also checks the [entry inventory](../RE-010-node115-action-entry-inventory/entries.tsv)
  against the ELF and records the remaining entry gaps at the comparison revision.
  The seed catalogue has no inferred addresses. No gate change or duplicate
  registration is requested.

## Reproduce

Run from the repository root with both Git revisions available and
`work/index/node-115-fde.tsv` from `make fde-index`. The authoring host was
macOS arm64 with Python 3.12.14, Capstone 5.0.7, pyelftools 0.33, rustc
1.95.0 (59807616e, LLVM 22.1.2) and the x86_64-unknown-linux-gnu standard
library. The script builds objects in a temporary directory under `work/`.
It reads the captured ELF only as data and runs neither target nor probes.

```sh
p=research/work-items/RE-010-i3924-pair23-B-handler-xrefs
python3 -B "$p/replay.py" > work/i3924-B.log
diff -u "$p/offline.log" work/i3924-B.log
python3 -BO "$p/replay.py" > work/i3924-B-opt.log
diff -u "$p/offline.log" work/i3924-B-opt.log
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

[replay.py](replay.py) pins both Rust inputs and builds each twice. It uses
`rustc +1.95.0 --edition=2024 --target=x86_64-unknown-linux-gnu -Ccodegen-units=1 -Copt-level=3 -Coverflow-checks=yes -Cllvm-args=-dse-memoryssa-scanlimit=0 --crate-type=bin --emit=obj`.
The old object section matches the old packet hash even with the current
options. The state prefix remains 2033 words for central and timed. Recording
uses the existing 2399-word hypothesis (+0xb70). These are isolated Rust
probes using the standard library without Cargo dependencies. Original build
settings, types and final link order are unknown.

## Evidence

Change types: non-ui

Test results: Both commands reproduced [offline.log](offline.log) and
[xrefs.tsv](xrefs.tsv). Two builds of each input gave identical objects
within the run. The old central body had 784/860 raw matches and 38
differences outside its own ten fields. The current source returns a
duplicate code from the loop to a common store. The second `bcmp` field
moves from +0x22d to +0x22c. All 820 bytes outside the ten fields now match.

Proof of change: The logged table consumers and call sites show both paths
for action 19 in each layout. The observations below use distinct target
intervals. The two upper copies share one iterator, which the log compares
from both builds.

| Body VA | Raw equal | Placed equal | FDE VA | Exception table VA |
| --- | ---: | ---: | --- | --- |
| 0x2c76380 | 822/860 | 860/860 | 0x118e130 | 0x270684 |
| 0x560d850 | 827/860 | 860/860 | 0x135f42c | 0x3b6e68 |
| 0x560d4f0 | 828/860 | 860/860 | 0x135f3d8 | 0x3b6e50 |
| 0x23876e0 | 522/538 | 538/538 | 0x10ffee8 | 0x214bdc |
| 0x5133d90 | 522/538 | 538/538 | 0x1320d58 | 0x38f2a4 |

Runtime logs: [Static replay](offline.log) preserves hashes, raw differences,
relocation offsets and destinations, FDE bytes, call-site ranges, landing
pads and controls. Replacing slot 19 with the valid slot 18 fails all six
bindings. Redirecting the iterator call to the other same-size function fails
each core comparison. Bit flips in bindings, the duplicate code, the CFA
program, the exception-table pointer and the landing pad are rejected.

### Placement and cleanup observations

The 3,521/3,656 raw code matches become 3,656/3,656 after placing only
compiler relocation fields. Each core has four PLT32 and six GOTPCREL
fields. Each cursor has two PC32 and two GOTPCREL fields. These are signed
four-byte displacements to the logged destination or GOT slot with addend
−4. No bytes are masked after placement. Target addresses are layout inputs.
The four 24-byte panic Locations have the object bytes and RELATIVE path
pointers to the same 95 bytes of `navigate.rs` at 0x43a956. The release
slot resolves to 0x635de30, the cursor panic slot to 0x1680c10, and the
resume PLT entry jumps through the imported `_Unwind_Resume` slot.

The shared 32-byte CIE at 0x103d604 matches after placing the PC32
personality reference at +19 to 0x64efa28, whose RELATIVE destination is
0x5cad7b0. Each FDE rebases its CIE back-distance at +4 and its two PC32
fields for function start and exception table at +8 and +17. All 332 FDE
bytes then match, including the CFA programs. All 104 bytes of the five
language-specific data areas (LSDAs) match unmodified, including padding.

- In each core, erase at +0x93 is inside [0x8d,0x98). Its cleanup lands
  at +0x33b and immediately jumps to +0x33d. Iterator advance at +0x293
  is inside [0x290,0x298) and lands directly at +0x33d.
- The common path saves the exception pointer, tests the first input word,
  conditionally releases the pointer at input+8 using that word and a zero
  third argument, then resumes unwinding at +0x357. The insertion call
  at +0x305 falls in [0x298,0x35c), which has no local landing pad.
  This is consistent with moving the input into insertion. The observations
  do not prove ownership or cleanup inside the insertion helper.
- Each cursor's first panic call at +0x203 has a landing at +0x218
  (`ud2`). Its second call at +0x212 has no local landing pad.

### Entry coverage at the fixed revision

[routes.py](routes.py) checks all six signed 92-slot tables, including the
three local inner no-op stores. It follows both normal branch successors to
the first calls, resolving RIP slots via ELF relocations. Every inventory
entry has a corresponding possible edge and the recorded extent agrees with
the encoded FDE. The 549 rows in [xrefs.tsv](xrefs.tsv) retain call sites,
destinations and raw counts from exact interval joins against the fixed
revision's generated code table across all components. A dash identifies
a missing aligned interval. The table does not test path feasibility or
independently rebuild the catalogue. Action names remain inferred.

| Scope | Registered / distinct | Registered / observed bytes |
| --- | ---: | ---: |
| Routers | 6/6 | 20,876/20,876 |
| Wrappers | 276/276 | 496,984/496,984 |
| Handler entries | 216/264 | 105,315/215,193 |
| Additional key and group selectors listed in #3924 | 6/6 | 2,502/2,502 |

The 48 missing handler intervals span 109,878 bytes. The 273 inner-router
edges include shared destinations for 16, 41 and 63 across copies and for
62/91 within each copy. All three `approve_agent3`, `vote_eth_deposit` and
`outcome_deploy` handlers have aligned comparisons. Central `spot_user`
still lacks one. All three `validator_l1_vote` starts are absent at this
revision. [The populated wrapper packet](../RE-010-node115-dispatch-arm-emulation/README.md)
separately reports coverage for the former 16 cases. This static replay
does not retest that behavior.

## Results and limitations

This addresses the specific display-core discrepancy. The compiler
boundaries for erase and upsert in the reused prototype are external calls.
Their bodies, allocator and personality semantics, runtime exception behavior,
whole-module denominator, downstream handler effects, emitted records,
authorization and replay behavior remain open. No integrated build, full
handler coverage or whole-ELF identity is claimed. Next compare the central
upsert at 0x2dbff30 and upper erase at 0x4ddd750 with the same typed value
and check their ownership transfers across calls and unwinding.

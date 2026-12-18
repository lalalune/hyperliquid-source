# RE-010 #3917 · Do the three Bridge2 decision wrappers link to the tracker model?

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Bridge callers, l1-shared tracker specializations and their cleanup paths.
All addresses are ELF VAs. Source base 6fbce5931b. Static comparison only.

## Result

The [deposit probe](../RE-011-i3917-bridge-deposit-decision/) returned a
supplied decision. The [finalization probe](../RE-011-node115-bridge-identity-batch-18/)
stopped at external recording calls. Here the three complete wrappers call
actual [tracker specializations](trackers.rs) in one linked image. Their
result is an optional triple of two maps and the value. [The wrappers](wrappers.rs)
use the original key and the returned value and drop both maps. Epoch and
withdrawal use [vote](../../../src/bridge/src/vote_decision.rs) directly.
The deposit specialization has a second voter population.

| State call sites | Wrapper range | Tracker | Raw equal | Equal outside RELA |
| --- | --- | --- | ---: | ---: |
| 0x44d65d7, 0x44d660b | 0x3f0e670..0x3f0e91a | 0x368d380 | 652/682 | 650/650 |
| 0x44d80c1 | 0x3f0e920..0x3f0eb08 | 0x368b9d0 | 463/488 | 460/460 |
| 0x44d7df5 | 0x3f0eb10..0x3f0ed7a | 0x368c5b0 | 593/618 | 590/590 |

Each wrapper calls at +0x32. The epoch path now connects a matched
wrapper to a matched 3035-byte tracker. On the other two paths only
the wrapper and selected callees match. Their trackers remain 3823/3933
and 3528/3529 bytes respectively (probe/target). The four incoming
sites are checked in the target only.

## Cleanup edges

The two sites in each tracker call the same result destructor. The last
column identifies the second-map release on unwind. These names describe
the compiled model. In particular the uninhabited second signer is an
inference from the generated code.

| Tracker | Two call sites | Result drop | Bytes | Second map |
| --- | --- | --- | ---: | --- |
| 0x368acd0 | 0x368b7ea, 0x368b9b1 | 0x36d5270 | 362 | 0x36cf740 |
| 0x368e2e0 | 0x368ecd8, 0x368ee99 | 0x36d3780 | 362 | 0x36cf740 |
| 0x368b9d0 | 0x368c3be, 0x368c598 | 0x36d18e0 | 330 | 0x36e1920 |
| 0x368c5b0 | 0x368d19a, 0x368d366 | 0x36d3a40 | 330 | 0x36e1920 |
| 0x368d380 | 0x368e0e9, 0x368e2ca | 0x36d69c0 | 362 | 0x36ce010 |

The wrapper unwind edges reach 0x3f1c650 for deposit and 0x3f46120 for
both finalizations. Their 171 and 139 bytes repeat the respective layouts
and bindings of 0x36ce010 and 0x36e1920. The signature result drops are
twins, as are the two 330-byte drops. Each pair has separate compiler
symbols and target FDEs. Grouping by equal bytes outside RELA, field
offsets and ordered target destinations leaves **nine distinct layouts**
among these 13 functions. Their representatives have 3148/3323 raw and
3135/3135 outside 47 fields. All are already measured in the registry.
No new coverage or gate change.

The [comparison](linked.json) includes these 13 physical FDEs plus the
[eight earlier comparisons](../RE-010-i3917-bridge-finalized-flow/integrated.py)
rebuilt with the triple return type. The earlier verifier runs with
three updated expected Rust drop symbols derived from the specializations.
There are 21 relocation-qualified bodies, zero raw-equal, 16190/16964 raw
bytes and 16132/16132 outside 208 four-byte linked .rela.text fields.
These totals describe the physical [linked output](linked.bin) only.
Two unmatched tracker extents are excluded. Each reference is checked
in both images. All 40-byte wrapper and 36-byte result exception tables
agree. The five map drops have no LSDA. Frame checks validate the CIE
distance and PC at FDE +4 and +8, and for zPLR the LSDA and indirect
personality links at FDE +17 and CIE +19 before excluding these four-byte
fields. No instruction edits or placement.

## Reproduce

Linux x86-64, rustc 1.95.0 (59807616e), Python 3.12.3, pyelftools 0.33,
Capstone 5.0.7. Run from repository root with the cached locked dependencies
of the [error model](../RE-005-node115-error-drop-glue/candidate/).
The verifier creates two clean directories in work/, compiles the base
rlib with bitcode and uses the locked overflow-checked ThinLTO release
profile and --emit-relocs. Pass --write to regenerate the two comparison
files. Only independently authored tests run.

```sh
p=research/work-items/RE-010-i3917-bridge-linked-decisions
python3 -B "$p/linked.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --locked --offline -j1 --manifest-path src/bridge/Cargo.toml --target-dir work/tests17 --test vote_decision --test finalize_vote
python3 -B -m pytest -q tests/test_bridge_signature_trackers_115.py tests/test_bridge_deposit_votes_115.py tests/test_action_wire_error_drop_glue_115.py tests/test_action_wire_error_drop_copies_115.py
make verify catalogue-check
```

[Offline output](offline.log) retains both build results and per-body
counts. Every single-byte change, omitted field and truncated body fails.
For the 13 wrapper and cleanup functions the checker also rejects each
redirected binding and mutations of frames, CIEs and available LSDAs.
The Rust tests include absent decisions, release order, and different
submitted and recorded values. They exercise the source model only.

## Remaining gaps

The final u64 forwarded by the finalization wrappers is unused by the
two tracker specializations. Its original type and meaning are unknown.
The model retains the earlier stand-ins for quorum and error payloads.
The five tree drains are checked as call destinations. The validator,
empty and signature drains at 0x3911120, 0x3909ff0 and 0x3909890 build to
958, 850 and 958 bytes against 938, 834 and 938. Equal lengths at
0x39094e0 and 0x39114d0 still leave instruction differences. Allocator,
personality, vtables, data placement, the full denominator and integrated
node identity remain open. Next isolate the tree drain code generation
shared by the validator drop and the insertion at 0x3cdf6b0.

## Following the five tree drains

The [Wave 20 library census](../RE-002-node115-wave20-mono-link/)
records cg2 for all five tree iterators. To test whether those bodies
also occur in the typed tracker build, run the same comparison with
two codegen units for the final binary crate. The only extra compiler
argument is `-Ccodegen-units=2`. The base rlib and locked dependencies
keep the original settings. The earlier 16-unit result remains a
separate comparison. Run from the same directory with the tools above.

```sh
p=research/work-items/RE-010-i3917-bridge-linked-decisions
python3 -B "$p/linked.py" --drains
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Two clean builds](drains.log) connect all ten tracker cleanup calls
to five complete result drops, three second-map drops and five distinct
IntoIter::dying_next bodies. Starting at the compiled calls distinguishes
the four 938-byte cases without picking a function by byte similarity.
[The records](drains.json) retain all 13 FDE comparisons and the
[unmodified linked symbols](drains.bin) in record order.

| Tree drain range | Inferred key and value | Leaf / internal sizes | Raw equal | Equal outside RELA |
| --- | --- | ---: | ---: | ---: |
| 0x3911120..0x39114ca | Digest, unit | 368 / 464 | 906/938 | 906/906 |
| 0x39094e0..0x390988a | Address, unit | 232 / 328 | 906/938 | 906/906 |
| 0x3909ff0..0x390a332 | NoVoter, unit | 16 / 112 | 802/834 | 802/802 |
| 0x3909890..0x3909c3a | Digest, Signature | 1160 / 1256 | 906/938 | 906/906 |
| 0x39114d0..0x391187a | NoVoter, Signature | 808 / 904 | 906/938 | 906/906 |

Each function has four static deallocation sites. The first and third
call RBX after loading the deallocator from slot 0x64df4a0. The other
two use that slot directly. ESI takes the larger size before CMOVE
selects the smaller size. The 96-byte increase is consistent with twelve
child pointers. Two PC-relative loads at the end identify navigate.rs
600:48 and 198:39 in both images. Each precedes a call through the
unwrap_failed slot (node 0x64df830). All five 20-byte exception tables
agree in full. The uninhabited key cases are static specializations.
No populated tree of such keys is inferred.

Across the 13 physical extents 6518/6813 bytes agree raw and 6501/6501
outside 78 actual four-byte fields. The two pairs of result-drop twins
leave 11 distinct layouts with 5861/5861 outside 65 fields. The five
drains alone contribute 4426/4426 outside 40 fields. The verifier
rejects mutations as above and an eight-byte size change for each
drain. For the two unit-payload results it checks the compiler's Votes
drop symbol at both call sites instead of a triple drop symbol.

These results overlap the earlier eight cleanup functions. No new
registry or gate credit. The two-unit deposit wrapper has 680 bytes
against 682. The epoch
and withdrawal wrappers have equal lengths but differ in 127 and 128
bytes outside the seven relocation fields in each. The controls retain
their complete compiler output, with no alignment for unequal extents.
These comparisons cannot establish a simultaneous match for both
builds or the original build profile. Next isolate which compilation
boundary preserves the 16-unit wrappers and the two-unit tree drains
in one image.

## Withdrawal tracker at 0x368c5b0 · partial result

Run from the root with the same locked dependencies.

```sh
p=research/work-items/RE-010-i3917-bridge-linked-decisions
python3 -B "$p/finalized.py"
```

The call at 0x3f0eb42 reaches the complete FDE [0x368c5b0, 0x368d379).
This separate experiment uses the default CGU count with
`-Cllvm-args=-memssa-check-limit=40`. It moves the digest into Done,
clones the saved digest and the first map, then pairs the digest with
the second clone before returning the triple. This is a code generation
hypothesis for the probe's concrete clone types. It does not establish
the original Rust expressions or the behavior of arbitrary Clone impls.

Two fresh builds yield the same [3529 bytes](finalized.bin) and
[comparison](finalized.json). The 715 instruction boundaries, branch
and landing edges, CFI under the masks above and entire LSDA agree.
The [prior probe](../RE-010-i3917-bridge-finalized-flow/result.py)
left 65 differences outside RELA. Here 3387/3529 bytes agree raw and
3379/3385 agree outside 36 four-byte fields. The two calls at
0x368d19a and 0x368d366 now resolve to the same triple destructor
corresponding to 0x36d3a40. The field walk checks symbols, destinations,
source locations and repeated references. Callee identities remain
hypotheses where their bodies have no independent match.

All six differences are low bytes of RSP displacements within
[0x368d03e, 0x368d06e). Each pair below is one 8-byte load and store.

| Order | Target source → destination | Probe source → destination |
| --- | --- | --- |
| 1 | +0x120 → +0x1e0 | +0x110 → +0x1d0 |
| 2 | +0x110 → +0x1d0 | +0x118 → +0x1d8 |
| 3 | +0x118 → +0x1d8 | +0x120 → +0x1e0 |

The prior symbolic stack interpreter checks the entire 80-byte transfer
starting at 0x368cffb, including no jump into the sequence and no
overlapping writes. Only RCX differs on exit. The LEA at 0x368d06e
overwrites it from R12 before use. This is a local observation under
ordinary stack access. No copy bytes are masked or reordered. The
[negative controls](finalized.log) cover mutations at every byte, each
missing field, truncation and a wrong stack slot at each of the six
positions on both sides. The comparison fails relocation-qualified
identity and remains unregistered. The next question is which lowering
of the second map copy emits the trailing word first.

### Where the three loads originate in this build

The [compiler dump excerpt](finalized.log) shows two transfers at
offsets 0 and 16 of stack object 8 immediately before LLVM's
`x86-avoid-sfb` pass. That pass splits the first 16-byte transfer
into two 8-byte transfers. The final 8-byte transfer stays last.
The ascending order is already present before machine scheduling.
A trailing-word-first copy before this split would be consistent
with the node. No target compiler intermediate form is available.

To reproduce the excerpt, run the following from the repository root
with `p` set as above. The second compilation enables diagnostic dumps.
The extracted symbol still compares byte-for-byte to finalized.bin.

```sh
d=$(mktemp -d "$PWD/work/finalized.XXXXXXXX")
PYTHONPATH="$p" python3 -B -c 'from linked import *; build(Path(sys.argv[1]), finalized=True)' "$d/probe"
(
  cd "$d/probe"
  cargo +1.95.0 rustc -j1 --offline --locked --release --bin node115_error_drop -- \
    --extern base=libbase.rlib -Clink-arg=-Wl,--emit-relocs \
    '-Cllvm-args=-memssa-check-limit=40 -filter-print-funcs=a368c5b0 -print-before=x86-avoid-sfb -print-after=x86-avoid-sfb'
) >"$d/dump" 2>&1
grep -E '^# .*Dump|MOV(APS|64)(rm %stack\.8,|mr %stack\.25,)' "$d/dump"
PYTHONPATH="$p" python3 -B - "$d/probe/target/release/node115_error_drop" <<'PY'
from linked import Image, Path, sys, HERE, require
image = Image(Path(sys.argv[1]).read_bytes(), False)
(pc, n), = [(a, n) for a, (s, n) in image.symbols.items() if s == 'a368c5b0']
require(image.read(pc, n) == (HERE/'finalized.bin').read_bytes(), 'dump changed symbol')
PY
```

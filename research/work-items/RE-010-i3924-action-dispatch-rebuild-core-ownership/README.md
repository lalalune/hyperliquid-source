# RE-010 #3924: display-name core ownership and native scan ABI

- Component: action-dispatch; worker 18; Linux x86-64 node #115 only.
- Target SHA-256: a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
- Base: c1bd32c4cff51a92e68da332b97e2023ee528de0.
- Fetched main: a3b36188d87ce1d2586de20425b261b58850664f.
- Claim: independently authored normal-return Rust boundary recovery, static ABI
  observations and **unmatched** compiler comparison. No gate changes.

## New question and overlap

The prior display-wrapper packet left core ownership and native storage ABI open.
The display-name-state crate implements logical BTreeMap behavior, and the earlier
display-name-path packet recognizes compact/tree storage. Neither implements this
native core boundary or compares a compiler-produced core body. This packet adds
the wrapped compact scan, tree iterator seed, helper register contracts, optional
old-value disposal and input transfer/release behavior. It does not replace or
modify prior evidence or the logical crate.

Inspected the display-name-path, display-name-decision, display-name-state and
display-wrapper packets, implementation paths in research/components.json, and
the catalogue. seed-candidates.json has no inferred reference-address seeds.
The single successful fetch and subsequent path-scoped log/diff against main
found no overlapping display-name changes. Newer order-exposure work is unrelated.
No inventory or literal interpretation changed, so make reproduce was not needed.

## Replay

From the assigned repository on the authorized Linux box:

```sh
make doctor verify >work/worker18/followup/doctor-verify.log 2>&1
python3 research/work-items/RE-010-i3924-action-dispatch-rebuild-core-ownership/replay.py
sha256sum -c research/work-items/RE-010-i3924-action-dispatch-rebuild-core-ownership/MANIFEST.sha256
```

Python 3 with pyelftools and Capstone 5.0.7, rustc 1.95.0
(59807616e 2026-04-14), GNU binutils 2.42. The replay imports ELF/FDE utilities
from the previous committed display-wrapper replay (included in this manifest);
it does not invoke that replay or modify its packet. Scratch output is under
work/worker18/core-ownership. Builds are sequential, with no Cargo downloads,
native binary execution, emulation or networking.

## Original observations

All addresses are linked ELF virtual addresses. Complete core FDE:
0x2c76380..0x2c766dc, 860 bytes. The script authenticates the entire target,
checks that FDE, decodes its complete body, checks all internal jump destinations,
and verifies the wrapper's direct call at 0x239228d. original.tsv is the compact
raw record for this one body; no broader dump is retained. This is not a whole
call-graph or component denominator.

The register-boundary model is RDI=output, RSI=state, RDX=20-byte key,
RCX=capacity/pointer/length descriptor. Normal returns put the output pointer in
RAX and write only its first u16. Every other output byte remains untouched.

At state+0x3f88 the four words select and describe storage:

| First word | Other words | Native scan interpretation |
| --- | --- | --- |
| Not 0x8000000000000000 | base, head, count | Compact 48-byte rows, value descriptor at +24 |
| 0x8000000000000000 | root, height, count | Tree iterator seed; storage helper supplies values |

The compact path subtracts capacity from head at most once when head>=capacity.
For nonzero count, its first span is min(count,capacity-start), with the remainder
at base. For count zero it makes both spans empty. Each row compares length at
+40 before passing its pointer at +32 to bcmp. The original has an inlined compact
loop and a general loop; the probe uses two explicit spans. Under valid container
invariants these yield the same order. No key exclusion or case folding occurs.

The nine tree iterator words are:
[present,0,root,height,present,0,root,height,root?count:0], where present is
root!=0. The helper at 0x23876e0 receives the iterator pointer in RDI and returns
the key/presence pointer in RAX and owned-value pointer in RDX. Null RAX ends
iteration. This pair is modeled with repr(C); the original Rust source type is
unknown. The helper's internal traversal remains external.

Ownership instructions establish:

- Empty input calls erase at 0x2dcd870, conditionally releases its returned old
  value, writes success, then conditionally releases the input allocation.
- Too-long, too-short and duplicate paths write 0xe2/0xe3/0xe4 and release the
  input iff its capacity is nonzero.
- A unique valid input copies exactly 20 key bytes and the three input words
  into temporary arguments for upsert at 0x2dbff30. It conditionally releases
  the returned old value, writes success and skips input release. The input
  descriptor itself is not cleared.
- An optional old value is released iff capacity is neither zero nor
  0x8000000000000000. Its unused fields may be uninitialized. probe.rs reads
  only capacity initially and pointer only when needed; it never assumes a
  complete initialized Owned result.
- Release calls forward pointer, capacity and a zero third argument to
  RELATIVE slot 0x64df4a0 -> 0x635de30. No allocator/alignment meaning is
  assigned to that third argument.
- The native landing pad at 0x2c766bd releases nonzero input capacity and calls
  0x63f0a50 (_Unwind_Resume@plt in objdump). The probe omits unwind behavior.

All ten core call sites and four local helper FDE hashes are in comparison.json.
bcmp uses GLOB_DAT slot 0x64df9f8, including the call through RBX loaded at
0x2c765a9. Helper body hashes establish identity of the referenced input windows,
not helper semantic closure.

## Implementation and checks

probe.rs is MIT Rust authored from the static instructions, not inferred source.
It is a standalone compiler probe with external helper declarations, not a new
crate or integrated node implementation. No target bytes are injected.

Two complete objects built with --edition=2024 --crate-type=lib --emit=obj
-C opt-level=3 -C panic=abort -C codegen-units=1 are identical. The complete
display_core STT_FUNC extent is **719 bytes versus 860 original bytes**.
The separate test-profile body is identical to that candidate. candidate.hex
retains the untouched source body; compiler.txt preserves disassembly and all
ten GOTPCREL relocation records with addend -4, referring to five unresolved
helper symbols. Three original direct helper calls become indirect references.
No placement, byte padding, truncation or normalization is applied. Normal-path
CFG and register allocation differ, and the original unwind cleanup is absent.
No aligned-byte percentage, normalized identity or complete behavioral identity
is claimed.

69 manually specified target instruction facts cover native fields, branches,
span arithmetic, iterator seed, helper ABI and ownership. Each has a one-byte
corruption control with whole-image/body hash checking deliberately bypassed;
all 69 reject. These are fact checks, not exhaustive proof of all instructions.

Three authored Rust tests contain 2,264 synthetic vectors: lengths 0..22;
optional-old capacities 0/1/31/sentinel; input capacity release controls;
four rejected lengths including usize::MAX with null state/key; every count
0..capacity and head 0..2*capacity for compact capacities 1..8, and a duplicate
at every logical position or no duplicate; tree seed, length filtering, case
difference and early termination. They check comparison order, released pointers
and sizes, transfer versus disposal, key bytes, output canaries, return pointer
and preservation of the input descriptor. Helper fixtures initialize only the
old fields the native caller may read.

These fixtures do not implement the native map mutation or tree traversal.
Zero/sentinel input capacities with nonempty names and empty-root/nonzero-count
cases are deliberate isolated field controls, not claims that such native
container states are valid. There is no native differential execution.

## Verification and remaining gaps

make doctor verify passed: analysis_ready=true, exact_rebuild_ready=false;
artifact signatures/imports and 9,658 existing manifests (70,592 entries) passed.
Final replay, repeated objects, test-profile comparison and all three tests
passed. A preliminary replay returned failure during development; the final
replay reruns every check after correcting partial optional-value reads.
The controller briefly failed to create a heredoc temporary file with
"no space left on device"; using the already-authorized single-command helper
form resolved command delivery. No environment or infrastructure was changed.
Compact final results are in validation.txt; manifest checks bind this packet.

Assumptions: valid readable input descriptor, valid compact backing storage and
head/count invariants, disjoint writable aligned output, valid 20-byte key when
accessed, and normally returning helpers. Native Rust type identities, aliasing
and unwind rules remain unknown. No new source integration, full helper/data
closure, allocation-failure recovery or whole-action/whole-ELF identity is claimed.
Coordinator full-suite/catalogue checks remain outstanding.

Next concrete question: recover the 0x23876e0 tree iterator's traversal and
boundary paths so the real scan helper can replace the synthetic Pair provider.

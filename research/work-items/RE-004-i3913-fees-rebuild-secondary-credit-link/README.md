# RE-004 #3913: secondary-credit linker comparison

Component: fees. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `70906a0a6480a642c9dc01cc86bcdb5a0934211f`; the assigned checkout
was dirty with unrelated untracked work, preserved without switching branches.
The coordinator reference is recorded in focused.json. No networking.

## New result and scope

The complete FDE at ELF VA **0x3c1a250..0x3c1a3eb** now has
**411/411 linked compiler bytes equal, zero masks**, conditional on explicit
external boundary bindings. Before linking: 368/411 raw bytes equal,
13 relocation fields, 43 unequal bytes. Both complete unlinked bytes and the
unequal offsets remain in comparison.json. Two clean builds and links agree.

Earlier credit-logic-wave1, fee-credit-identity and indexed-fee-credit packets
already recovered the function's semantics and relocation-qualified body.
The coordinator w15 snapshot also contains fees-relocations-wave2: its
three placed hash/lookup/default witnesses yield 377/411 bytes, leaving ten
relocation fields. That exact record and candidate bytes are pinned in
focused.json; this packet does not claim those earlier nine improved bytes.
They left complete linking open. This packet resolves that comparison gap only; it is
not another recovered function, full helper implementation, or gate change.
The prior extra-credit-link packet concerns a different FDE (0x3c1a3f0).
No prior packet, registered Rust source or generated registry is modified.

## Evidence and implementation

`focused.json` pins the exact earlier comparison and fees component records,
seed snapshot, complete target digest, body, raw FDE/CIE, both observed direct
calls at 0x3c1b29b and 0x3c1b315 in the distribution owner, Location record and
string, and actual dynamic relocations. `observations.txt` is the compact full
function disassembly, not a whole-binary dump. Addresses are ELF VAs; the
replay independently maps them through ELF sections. The captured FDE at
0xe5134c has length 411; its CIE is validated as zR/pcrel-sdata4.
The zero-fee path returns before the prologue. Nonzero fees visit the primary
cell +8 and the secondary cell +0 with independent saturating adds. The two
overflow continuations rejoin their respective stores after a logger call.

`harness/` is unmodified MIT reuse of the independently authored
credit-logic-wave1 reconstruction, copied from extra-credit-link; each file's
exact digest and immediate provenance is in source-provenance.json. Its
Cargo.lock pins indexmap 2.7.1, hashbrown 0.15.2, equivalent 1.0.3 and
allocator-api2 0.2.22. These are build inputs, not a claim of recovered target
versions. Dependencies must already be cached; builds use offline/locked,
rustc 1.95.0, release opt-level 3, overflow checks, one codegen unit, no LTO,
relocation-model=pie, and at most two jobs. No machine-specific Cargo path or
mutable registry hash is a proof dependency. No copied target instructions
are placed in the candidate, and no captured binary is executed.

The replay reuses and adapts the MIT extra-credit link machinery. It checks
all compiler STT_FUNC/section extents and the 13 original RELA entries
(offset/type/addend=-4). A comparison object changes only symbol metadata
(section index/value/size) to absolute external boundaries. Reversing these
edits must restore the entire compiler object. Repeated Location/logger symbols
are edited once and consistently; every function and RELA section byte remains
unchanged. GNU ld 2.42 applies nine PLT32, two PC32 and two GOTPCREL relocations
with --no-relax --gc-sections. No undefined-symbol suppression or instruction
patching. The generated ELF is only a static comparison artifact.

| Relocation offsets | Bound destination | Unrecovered boundary |
|---|---|---|
| 54, 119, 193 | 0x4717440, 0x3ee6280, 0x4717c50 | user hash, lookup, default |
| 216, 224 | 0x3cd7aa0, 0x3f14bc0 | primary token entry/default |
| 266, 274 | 0x3cd5840, 0x3f171d0 | secondary user entry/default |
| 293, 301 | 0x3cd0da0, 0x3f14f20 | secondary token entry/default |
| 337, 377 | 0x6487460 | Location: l1/src/qtys/mod.rs:835:1 |
| 348, 388 | GOT 0x64e4ea8 -> 0x4524e40 | overflow logger |

All destinations are decoded again from target rel32 fields; Location and
logger pointers are checked against R_X86_64_RELATIVE records. The names and
Rust type/layout choices are inferred; helper bodies, ABI correctness, source
aliasing, Location contents in the rebuilt image, and the original global
GOT/unwind layout are not recovered by external address binding.

## Controls and limitations

Thirteen binding changes, a moved GOT slot, 411 single-byte flips, two extent
changes and 39 relocation metadata corruptions are rejected. The two logger
controls deliberately retain identical text while changing GOT contents;
this negative result is preserved. Duplicate symbol controls affect both uses.
There is no text masking. Only anonymous compiler Location symbol names in
the JSON report are canonicalized because source paths change their names.

`arithmetic.py` statically interprets the two bounded post-lookup accumulation
blocks, not the entire function or map implementations. It checks 1,210 paired
nonzero cases (2,420 block evaluations) across zero, small values, 2^32, 2^63,
MAX-2, MAX-1 and MAX, including all combinations of overflow/non-overflow.
Another 121 zero-fee inputs validate the decoded early-return route. Six
instruction corruptions fail. Logger summaries assume normal return and no
cell mutation, and deliberately clobber caller-saved registers/flags. Both
original and linked bytes pass the same checks. This is a static model,
not captured execution or proof of opaque calls.

## Replay

From repository root, with installed Rust 1.95.0, GNU ld, Python, pyelftools,
Capstone and the cached locked dependencies:

```sh
python3 research/work-items/RE-004-i3913-fees-rebuild-secondary-credit-link/replay.py
(cd research/work-items/RE-004-i3913-fees-rebuild-secondary-credit-link && sha256sum -c MANIFEST.sha256)
make doctor verify >work/w28-fees-next/doctor-verify.log 2>&1
make reproduce >work/w28-fees-next/reproduce.log 2>&1
git diff --check
```

Replay has no required arguments, validates the manifest and exact archived
results, and creates scratch under the invoking directory's work/. Optional
NODE115_ELF selects the same digest-authenticated read-only artifact for an
isolated copy. It needs no previous packet, Git object or full shared registry.
`capture.py` documents one-time collection and its historical inputs; it is
not a replay prerequisite. Two isolated absolute-path runs also check individual
source file hashes in Python, independently of Cargo fingerprints.
See verification.txt for actual commands/status and the initial preflight issue.

No full suite/catalogue claim: coordinator owns those checks. No gate request.
Next gap: integrate actual helper objects (including the three existing
witnesses), close the remaining map-helper/ABI gaps and emit real diagnostic
data. This conditional
function-level link does not establish whole fees or node identity.

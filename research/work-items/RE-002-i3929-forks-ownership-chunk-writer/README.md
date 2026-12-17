# RE-002 #3929: Hyper chunk-writer callback ownership

RR-02 bounded attribution, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `43a5e7b3b350dc23760d0c3f567829d2ef6afa36`. No gate or coverage change.

## Question and result

The [ThinLTO census](../RE-002-node115-zforks-thinlto-byte-matches/README.md)
matched two 191-byte `ChunkSize::write_str` bodies from Hyper 0.14.16, labeling
`0x2e6dd10` as ambiguous `high_entropy_multi_copy` and `0x2e86a10` as
`zfork_location_authenticated`. Which callback group owns the ambiguous copy,
and does its compiled bounded append implementation actually differ?

The vendor and fork copies have the same operations. Three independent panic
Locations per body distinguish their ownership, and the address-taken callback
chain reaches distinct formatting vtables and consumers:

| ELF VA complete FDE | Ownership | Vtable start | Callback GOT |
| --- | --- | --- | --- |
| `0x2e6dd10..0x2e6ddcf` | vendor Hyper | `0x6457020` | `0x64e89f0` |
| `0x2e86a10..0x2e86acf` | private Hyper fork | `0x645b7c8` | `0x64e8a30` |

Both vtable headers encode null drop, size 20, alignment 1. Their three methods
resolve respectively to the writer, a 157-byte formatting shim, and a 19-byte
formatting shim. Those other methods are identified by addresses and xrefs;
this packet does not claim their independent compiler equivalence.

A bounded scan finds **15 instruction-boundary references**: 11 consumers load
one of the vtables; four shim references use the corresponding GOT slot or
vtable. The 11 consumers contain agreeing Hyper Locations (nine fork, two
vendor). The four shims have no Hyper Location witnesses. There are zero
confirmed direct E8/E9 calls to either writer. This extends the leaf attribution
to the callback group without assigning ownership from address proximity.

Observation: the vendor leaf points to
`/home/ubuntu/hl/code_Mainnet/z_vendor/hyper/src/proto/h1/encode.rs`, while the
fork leaf points to `z_forks/hyper-fork/src/proto/h1/encode.rs`. Both use
322:25, 324:14 and 325:9. These are target-embedded paths, not accessed paths.
Inference: these are the respective vendor/fork chunk-writer implementations.
Exact upstream revision is **not** distinguished by this shared function.

## Independent compiler proof

`model.rs` is independently authored MIT Rust, with no dependencies. It models
the observed append to an 18-byte slice, with the used-byte counter at offset 19.
Byte 18 is unaccessed by the writer; the model field named `spare` is an explicit
layout assumption, not a recovered original field name or meaning. The model
uses the observed expectation message and Rust standard slice-write behavior.
No target machine code or addresses are placed into compiler output.

Two fresh sequential Rust 1.95.0 ThinLTO builds produce the same full 191-byte
body, SHA-256 `e54e87b87606924385b658252974cb53fc4cb66bc3407dcaade1d2b7752a8a94`.
For each target, all **139 non-relocation bytes** match; 139/191 bytes also match
raw. Thirteen real object relocations mask 52 bytes. No extra normalization is
applied. The JSON records every mask, addend, symbol, actual target destination,
complete leaf disassembly, file offset, FDE extent and body hash.

The compiled negative changes capacity from 18 to 17 while preserving object
layout. It differs at unmasked offsets **19, 27, 85** against both targets.
Static boundary cases include used=0/17/18/19/255, zero input, exact remaining
capacity and one byte beyond it. These are calculations from observed branch
predicates, not execution tests. At used=17/input=1, the positive permits the
append and the compiled negative takes its short-write path.

The target copies the minimum of input length and remaining space before its
short-write expectation branch. It updates the counter only on the success
path. There is also the slice-bound branch and a checked byte-add branch.
The complete disassembly retains those branches and the unwind cleanup path.

The expectation string is compared through its data relocation. The `memcpy`
GOT entry is authenticated as a named external ELF relocation; other helper
GOT entries resolve through real RELATIVE relocations. Panic Location records
are checked against the target, not normalized into source identity. Remaining
helper bodies, error-object data/vtable equivalence and unwind metadata are
outside this comparison. This is not a complete linked-body identity proof.

Controls reject all 139 single-bit mutations outside relocation fields, both
shortened/extended FDE extents, swapped leaf owners, and swapped vtables for
all 11 witnessed consumers. Relocation masks derive from compiler objects,
not from differing target bytes.

## Replay and verification

Run from the authorized repository root on Linux, with Rust 1.95.0
`(59807616e 2026-04-14)`, Python 3, pyelftools and Capstone (version retained
in JSON). All compilation is sequential, with one compiler at a time; exact
flags are in `replay.py`: edition 2021, opt-level=3, overflow-checks=yes,
lto=thin, save-temps. Build products remain under ignored `work/worker47/`.

```sh
make doctor > work/worker47-doctor.log 2>&1
make verify > work/worker47-verify.log 2>&1
make reproduce > work/worker47/chunk-reproduce.log 2>&1
python3 -B research/work-items/RE-002-i3929-forks-ownership-chunk-writer/replay.py
(cd research/work-items/RE-002-i3929-forks-ownership-chunk-writer && sha256sum -c MANIFEST.sha256)
```

`offline.log` records an independent replay. `validation.log` retains compact
original repository check output. The script reuses static parsing helpers
from the previous decoded-length packet and `tools/x86_115.py`; it does not
use their interpreter. No captured binary, compiled probe or emulation is run.
The seed catalogue is checked for target identity (zero candidate items).
The prior census supplies names/leads only; FDEs, bytes, Locations and xrefs
are re-derived from the authenticated target.

An exploratory probe using `unwrap` and a direct call had a different message
and optimized-away result register, so it did not match. Retaining the trait
function pointer and using the observed expectation message gave the full
match. An initial replay also rejected the external `memcpy` slot because it
only handled RELATIVE entries; the final checker explicitly validates its
named GLOB_DAT relocation. Neither failed approach contributes matching credit.

## Scope and remaining gaps

Existing READMEs were searched for `ChunkSize`, `2e6dd10`, and `2e86a10` before
selection; none documented this paired ownership proof. Latest-main inspection
at `ca73f2956` found no new chunk-writer packet overlap. Prior decoded-length
work is preserved. All authored changes are inside this new directory.

This resolves the ambiguous vendor leaf and its callback relationships, adding
zero registered bytes. The xref scan covers specified RIP-relative MOV/LEA,
indirect CALL/JMP, and direct E8/E9 encodings, validated from containing FDE
starts. It does not establish all possible pointer flows or a whole-crate
function denominator. Exact Hyper version, private patch set, remaining helper
closure, production build flags and whole-node equivalence remain open.
The next question is whether a version-sensitive function reached from these
now separated callback groups distinguishes the upstream snapshots.
Baseline/final full suite and shared catalogue updates remain coordinator-owned.

# RE-001 #11387 / #3929: H2 PING payload Debug callback

Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component allocation: RPC transport dependencies / foundation.
New implementation, replay and documentation: MIT.

## Bounded result

The complete, previously unregistered callback at ELF VA
`0x17a46a0..0x17a46a8` forwards Debug formatting of a reference to an eight-byte
array. It belongs to the `payload` field of the H2 PING Debug implementation.
An independently authored Rust callback reproduces all eight bytes after its
one real PLT32 relocation is resolved to the target's existing array formatter.
There are no instruction masks, hand-written assembly or transplanted code.

Compiled alternatives distinguish an extra reference, no reference and a slice.
The sixteen-byte-array alternative deliberately has **identical callback code**;
its helper visits sixteen elements instead of the target's eight. This rejects
an otherwise plausible false attribution and demonstrates why callback bytes
alone cannot establish the payload type.

This resolves one native callback/ABI ownership gap in the RPC dependency
analysis. It does **not** distinguish H2 releases: the existing PING ownership
record names compatible 0.3.26, 0.3.27 and 0.4.11 builds. The exact dependency
version requested by the broader issue remains unresolved. No coverage,
registry or milestone credit is requested.

## Baseline and duplicate checks

HEAD was `eef3a97ac8c7d2bdf7694a5ced5127e3a7e82982`. The untracked
w11n43 packet was preserved and the existing branch retained under the dirty-tree
instruction. No fetch, pull, reset, shared-source edit or external operation ran.
The coordinator reference was also inspected:
`412ab4c39014d6b8e885ac4b20574f3c34b67551` (`coordinator/w14`). Neither its
registry (including every shard) nor HEAD's registry overlaps this callback.
A focused README search on that reference found no `17a46a0` packet.
These are retained-snapshot observations, not a claim about newer remote main.

Only this new packet is changed. No existing source was modified, including
manifest-pinned sources. `elf.py` is a copied MIT reader from the prior w13n43
packet, not a runtime dependency on it. `capture.py` shows the original focused
extraction. Replay needs neither the registry nor historical git objects.

## Observations

`target.json` pins the complete artifact digest, selected raw function bytes,
actual decoded FDEs and their offsets within `.eh_frame`, two vtables and four
literal spans. All addresses are ELF VAs before load bias. No executable under
artifacts is run; target data is only parsed or disassembled.

The callback loads `[rdi]` into `rdi`, leaves the formatter in `rsi`, and directly
tail-jumps to `0x17aad90`. The FDE ends after that jump, excluding alignment
padding. The referenced vtable at `0x641b588` contains drop/size/alignment/Debug
words `[0, 8, 8, 0x17a46a0]`. Pointer values are read from ELF RELATIVE addends;
raw on-disk pointer words alone are not interpreted as loaded pointers.

The complete PING Debug caller starts at `0x17a6930`. At `0x17a693f` it forms
`self + 1` and stores that payload address on the stack. At `0x17a6994` it
selects the literal `payload`; at `0x17a699b` it selects the callback vtable;
at `0x17a69a2` it passes the address of the saved reference to DebugStruct::field.
The caller's `Ping` literal and its existing published-crate ownership record
corroborate that relationship. `focused-inputs.json` preserves precisely the
caller and callee ownership records, not a hash of the whole mutable registry.

The target array helper visits consecutive byte addresses 0 through 7 and calls
DebugList::entry eight times. Its element vtable at `0x641b530` points to
`0x17a4570`, whose complete body reads the byte through a reference and handles
numeric formatting flags. The literal brackets and these bodies are pinned.
The complete helper has an existing array Debug attribution; this packet does
not claim that helper as new work or infer H2 ownership from adjacency alone.

## Independent implementation and comparisons

`probe.rs` uses Rust's public formatting API and independently written reference
adapters; it does not copy inferred H2 source. The offline ownership sources are
the existing published-crate compilation records identified in focused-inputs.json.
No third-party source, archive or network access is required by this replay.

Build: rustc 1.95.0, edition 2021, opt-level 3, one codegen unit, default PIC and
unwind settings, library object emission. No Cargo dependencies, build script,
Cargo cache or machine-specific source path is required. Tool versions are in
offline.log. Python requires pyelftools and Capstone; binutils is inspected for
version provenance. The FDE reader decodes the actual selected FDE/CIE after
locating it in `.eh_frame_hdr`; starts alone are not treated as boundaries.

The positive object's real relocation is `R_X86_64_PLT32` at callback offset 4,
addend -4, to the independently compiled eight-element helper. Replay resolves
it using S + A - P with S = `0x17aad90`, and requires full-body equality.
This is a callback placement comparison: **the new helper does not reproduce
the complete target helper**. Its extent is 236 versus 293 bytes, with different
formatting-builder inlining. Both full raw bodies and hashes are retained.
The caller's indirect DebugStruct implementation, the helper's formatting
callbacks, compiler layout outside this adapter, and whole-library linkage
remain outside this equivalence claim. No semantic equivalence of all helper
calls is implied by counting element visits.

## Replay and controls

From the repository root:

```sh
p=research/work-items/RE-001-i11387-w14n43-h2-ping-debug
python3 -B "$p/replay.py"
python3 -B "$p/isolation.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

No arguments are required. An optional NODE115_ELF override still requires the
full artifact digest. Scratch output stays inside this packet's ignored
`.scratch`. The isolation script copies only this packet and the target into
two different absolute directory depths and runs each replay from its isolated
root, without the override. It does not read prior evidence packets or sources.

Positive checks cover the digest, FDEs, raw bodies, focused ownership hashes,
relocated vtable slots, caller label/vtable edges, reference ABI, eight-element
helper and complete placed callback. Negative controls reject four compiled
alternatives, including the same-instruction sixteen-byte case, plus a changed
load register, truncated body, changed tail displacement, wrong digest, wrong
extent and changed vtable callback. The tests run only newly compiled Rust.
They cover each byte position with values 0..255, ordinary and alternate Debug,
an explicit boundary-value output and writer-error propagation. These are
implementation boundary tests, not differential execution of the captured node.

## Validation and limits

`checks.log`: make doctor verify passed. `reproduce.log`: make reproduce passed.
`offline.log`: root replay and both Rust tests passed. `isolation.log`: both
isolated replays and their tests passed. No unsharded full make test was run.
Final packet manifest verification and staged git diff --check passed.
The additional make catalogue-check failed on pre-existing stale
research/catalogue/byte-coverage.json (catalogue-check.log). Shared generated
files were left unchanged; this failure is not reported as a passing check.

`initial-replay.log` retains the first failed replay: the experimental object
reader tried to resolve an undefined external symbol in the slice negative
control as a section. The packet-only reader was corrected to retain an absent
section for undefined symbols. All controls remained enabled on the successful
replays. The compiler's harmless unused View warning is retained as well.

This is a complete native adapter reconstruction with a bounded ownership
result, not a complete H2 reconstruction or exact crate pin. No release-sensitive
code difference was found here. Next: compare a release-sensitive H2 parser or
settings path using authenticated local versions, rather than treating this
shared formatting callback as version evidence.

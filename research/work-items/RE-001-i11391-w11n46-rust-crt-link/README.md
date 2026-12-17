# RE-001 #11391 / #3929: real Rust link versus scalar CRT

Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `d448906aa` (coordinator/w11). Allocation: foundation, linker/startup
provenance. All authored code/docs are MIT. Only this new packet is changed.

## Bounded result and novelty

An ordinary independently authored empty Rust main, compiled and linked with
installed Rust 1.95.0 and its normal Linux system link inputs, supplies a complete
27-byte `.init` with the same instructions and weak imported call relationship
as #115. The sole normalized operand is its four-byte RIP-relative displacement.
A separately checked 13-byte `.fini` is raw-equal. Two default builds produce the
same entire candidate ELF. No target addresses, linker scripts, assembly, captured
bytes or target layout enter the candidate build.

This is a new **real Rust executable experiment**, not a new function discovery.
The requested uncovered init/fini address does not exist in the inspected scope:
`RE-002-node115-crt-init-fini` already describes both entries, and
`RE-002-node115-crt-plt-source-link` already supplies placed object comparisons.
`RE-002-node115-crt-object-windows` explicitly excludes these sections from its
`.text` registry. Those observations are prior work, not credited here. The gap
addressed here is a normal Rust compiler/link-driver build compared at its own
addresses, with an independent settings control. No byte registry, percentage,
component gate, new-address or newly recovered Rust-function claim is made.
The previous worker's prof.stats callback packet is unrelated and untouched.

## Evidence

All coordinates are ELF virtual addresses unless marked as file offsets.
The complete target `.init` is `[0x63f0a00,0x63f0a1b)`, file offset
`0x63efa00`; `.fini` is `[0x63f0a1c,0x63f0a29)`, offset `0x63efa1c`.
Section extents, complete return-terminated disassembly and matching DT_INIT /
DT_FINI values establish the selected boundaries; no unwind seed is used.
`target-disassembly.txt` is the focused GNU objdump output.

The `.init+8` load resolves to GOT `0x64df460`. The sole relocation at that slot
is R_X86_64_GLOB_DAT (6), zero addend, undefined STB_WEAK `__gmon_start__`.
The replay resolves the candidate load independently and requires exactly the
same import relationship. It checks the entire instruction sequence including
stack subtraction/addition, null guard, indirect call and RET. The external
call's implementation is not reconstructed. Dynamic tags are the demonstrated
incoming references; no exhaustive indirect xref or caller census is claimed.

`observations.json` retains the complete raw section bytes, addresses, offsets,
flags, all selected import fields, dynamic tags, whole-file digests, needed
libraries, comments and tool identities. Target and candidate differ at `.init`
offsets 11, 12 and 13. Mask `[11,15)` covers only that one decoded displacement;
the relocation and resolved destination must validate before normalization.
All 13 held-out `.fini` bytes compare directly, with no masks or address fitting.
The target has seven needed libraries; the minimal candidate has two. These
are not equivalent whole programs.

## Independent controls

The replay builds default candidates twice, then a third from the identical
Rust source with `-C relro-level=off`. All builds use `opt-level=3`, ThinLTO,
16 codegen units and edition 2024. These are explicit experiment settings,
not recovered target settings. No flag search or tuning to `.fini` is performed.

The changed build still passes the `.init` relationship comparison and the
separate raw `.fini` comparison. It has no PT_GNU_RELRO segment. Its BIND_NOW
and PIE flags remain present. The settings predicate checks ET_DYN, DF_1_PIE,
immediate binding, and containment of the eight-byte gmon slot in PT_GNU_RELRO.
It passes for target/default and fails for the changed build. This predicate
is deliberately narrower than a complete hardening audit: other GOT slots,
constructor arrays and every writable segment are not validated by it.
Thus scalar startup equality cannot establish RELRO settings, even with the
same compiler, linker stamp, source and optimization flags.

Corruption controls independently reject each single-byte mutation of both
complete sections (40 trials), six import relationship mutations, four section
extent boundary mutations, and two dynamic-entry mutations. Displacement
mutations are rejected by the unchanged, separately resolved relocation record,
even though the comparison normalizes that field. These are comparator controls,
not target execution or behavioral differential tests. `.fini` remains separate
from `.init` matching and the settings predicate.

## Replay and tools

From repository root, with the materialized authenticated target, Python 3.12,
pyelftools, installed rustc 1.95.0, cc and binutils:

```sh
python3 research/work-items/RE-001-i11391-w11n46-rust-crt-link/replay.py
(cd research/work-items/RE-001-i11391-w11n46-rust-crt-link && sha256sum -c MANIFEST.sha256)
```

No arguments, downloads, package installation or services are needed. Temporary
compiler outputs stay under this packet and are removed automatically. No ELF
is executed, including the new binaries. The replay requires exact equality to
the recorded JSON, so compiler/system-library changes fail visibly. Candidate
source is MIT; normal linked system CRT/std code retains its upstream license
(glibc LGPL with applicable linking exception, GCC runtime exception, Rust
MIT/Apache-2.0 and LLVM exception as applicable). No upstream code or binary is
redistributed here, and exact original package provenance is not established.
The candidate `.comment` identifies LLD 22.1.2 and GCC Ubuntu 13.3.0; rustc's
full commit and cc/readelf versions are retained. There is no Cargo dependency
graph or lockfile: the single source is built directly with rustc and std.

## Verification and limits

See `verification.txt` and `offline.log`. Baseline `make doctor verify` passed;
doctor reports analysis ready, exact rebuild not ready, and no Ghidra.
The prior scalar CRT verifier passes. `make catalogue-check` fails on a
pre-existing, unchanged registered digest for
`RE-007-i3916-risk-tier-by-leverage/records.json`; this packet does not repair it.
No literal/inventory interpretation or generated inventory changes were made,
so `make reproduce` is not required for these direct ELF-section comparisons.

This resolves the bounded real-link experiment only. It does not recover the
node's original flags, link ordering, runtime loader behavior, original package
revisions, constructor semantics, or an integrated node. A useful next question
is whether independently rebuilt constructor-bearing Rust programs preserve the
observed init-array relocation ordering under controlled linker inputs.

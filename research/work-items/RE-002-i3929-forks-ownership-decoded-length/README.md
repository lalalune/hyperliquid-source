# RE-002 #3929: distinguish the two Hyper DecodedLength consumers

RR-02 partial fork attribution, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `8409173c6cb66551396240d752e8c47772b1df9b`. No gate change.

The earlier [zforks compiler census](../RE-002-node115-zforks-thinlto-byte-matches/README.md)
labels both 153-byte `DecodedLength::fmt` bodies as `high_entropy_multi_copy`,
with the same Hyper 0.14.16 compiler body and two target hits. This leaves
which copy serves the private fork unresolved. The closure audit only follows
panic Locations and cannot attribute these panic-free formatters. A search of
existing packet READMEs for both addresses and `DecodedLength` found no
separate ownership proof. A pre-commit fetch advanced origin/main to
`b7afab269`; its new RE-002 work concerns Serde census ownership, with no
Hyper/DecodedLength packet overlap. The authenticated seed catalogue has no seed items.

## New evidence

| Complete ELF VA FDE | Callback GOT slot | Observed consumer context |
| --- | --- | --- |
| `0x2e6b000..0x2e6b099` | `0x64e7638` | vendor Hyper |
| `0x2e8d2a0..0x2e8d339` | `0x64e0470` | private Hyper fork |

`.rela.dyn` resolves the slots to the corresponding leaf. Four instruction-boundary
loads use these slots, followed immediately by storing the callback into a
format argument. Complete containing FDE decoding identifies their Hyper panic
Locations independently of the leaf's identical normalized bytes:

| Load VA | Containing FDE | Hyper Location witnesses | Context |
| --- | --- | ---: | --- |
| `0x14df954` | `0x14ddb10..0x14e1e42` | 26 | fork |
| `0x172b6fa` | `0x172b2b0..0x172be5d` | 5 | fork |
| `0x2b02fa9` | `0x2b018e0..0x2b05403` | 22 | vendor |
| `0x2b06479` | `0x2b05410..0x2b09711` | 26 | fork |

All Hyper Locations in each consumer agree: `z_forks/hyper-fork/` or
`/home/ubuntu/hl/code_Mainnet/z_vendor/hyper/`. These are embedded target build
paths, not accessed filesystem paths. The scan covers RIP-relative MOV/LEA
and indirect CALL/JMP encodings specified in `replay.py`; candidates are
validated by decoding from their actual FDE start. It is not an exhaustive
proof against every possible address-taking encoding or data-only reference.
The JSON retains all leaf instructions, compact consumer excerpts, two witness
Locations per consumer, full consumer hashes, ELF file offsets and FDE bounds.
Every witness is re-derived and checked during replay; the counts include all
Hyper witnesses, not just the retained examples.

**Observation:** three fork-bearing consumers use the second copy, and one
vendor-bearing consumer uses the first. **Inference:** these are the respective
fork/vendor `DecodedLength` formatter instances. Exact defining crate metadata
and version are not recoverable from this identical shared implementation.

## Independent compiler comparison and controls

`model.rs` is independently authored MIT Rust, with no external crates. It models
only the observed four-way formatting rule: zero is `empty`, `u64::MAX` is
`close-delimited`, `u64::MAX-1` is `chunked encoding`, otherwise the decimal
content length is formatted. No target bytes or addresses are inserted into
compiler output. Two fresh Rust 1.95.0 ThinLTO builds produce identical complete
153-byte bodies and relocation records; the body hash is
`810eec1ba400d3f7eb83e11702c0478c951eb65a6ae7b50adbbc2f0edd5b9fb9`.

Each target matches all 129 bytes outside six compiler-generated four-byte
PC32/GOTPCREL fields at offsets 34, 59, 84, 114, 133 and 144. Raw differences
and raw-equal counts remain in `observations.json`. The four data destinations
are compared separately, including the complete 27-byte compressed format
literal. The two helper slots resolve through real RELATIVE relocations;
helper body equivalence and the dynamically selected writer vtable remain open.
No final placed-body or raw identity credit is claimed.

* A compiled `u64::MAX-2` sentinel variant differs at unmasked offset 6 and
  fails against both targets. Static predicate boundaries cover 0, 1, MAX-2,
  MAX-1 and MAX; these are not target execution results.
* A compiled `EMPTY` variant has identical bytes outside relocations but fails
  the literal comparison against both targets. This demonstrates why opcode
  matching alone does not prove meaning or ownership.
* Swapping fork/vendor labels fails all four consumer witness checks.
* All 129 single-bit unmasked-byte mutations and both truncated/extended FDE
  controls fail. Masks come from object relocations, not target differences.

An exploratory non-LTO library build of the initial model produced 162 bytes
and did not match. ThinLTO plus branch-local numeric binding reproduces the
153-byte body. This establishes a sufficient probe configuration, not the
production node's whole-program LTO setting.

## Reproduce and verification

From the repository root on the authorized Linux build checkout:

```sh
make doctor verify > work/worker47/doctor-verify.log 2>&1
make reproduce > work/worker47/reproduce.log 2>&1
python3 -B research/work-items/RE-002-i3929-forks-ownership-decoded-length/replay.py
(cd research/work-items/RE-002-i3929-forks-ownership-decoded-length && sha256sum -c MANIFEST.sha256)
```

Rust `1.95.0 (59807616e 2026-04-14)`, default `x86_64-unknown-linux-gnu`
host, edition 2021, `opt-level=3`, `overflow-checks=yes`, `lto=thin`,
`save-temps`; Python with Capstone and pyelftools. Exact flags are in the
replay script. Compiler invocations are sequential (one build job); temporary
objects and unexecuted executables remain under ignored `work/worker47/`.
No downloads, captured execution, probe execution, network or emulation.
The script uses only the static ELF/FDE portion of `tools/x86_115.py`.
`offline.log` records the independently replayed result. `validation.log`
contains compact original repository-check output; full logs remain under work.
Baseline/final full test suite and catalogue are coordinator-owned.

## Remaining gaps

This resolves consumer ownership for two already compared leaves, adding zero
coverage bytes. It does not identify an exact Hyper version, upstream commit,
private patch set, whole crate graph, arbitrary pointer consumers, helper/vtable
closure, or production runtime behavior. No component or RR-02 gate changes.
The next useful question is whether a version-sensitive Hyper function reached
from these independently distinguished contexts separates candidate releases;
these identical formatter bodies cannot do that.

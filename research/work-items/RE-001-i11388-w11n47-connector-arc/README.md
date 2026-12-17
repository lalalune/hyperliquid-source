# RE-001 #11388 / #3929: private connector Config Arc cleanup

Component: network transport/private Hyper fork. Worker 47, new packet only.
Base and supplied coordinator snapshot: `d448906aa8ddf1433cf75a57e8d4757c278f0a54`.
Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Authored Rust and Python are MIT. No progress, registry or shared-source changes.

## Result and scope

Recovered the complete previously unregistered FDE **ELF VA
`0x2e8a280..0x2e8a2eb`**, an Arc slow-drop specialization reached from the
private HTTP connector. Two independently compiled Rust objects reproduce all
91 non-relocation bytes of its 107-byte body, including the unwind cleanup.
This is a new cleanup-function comparison, not another override-selector or
Writing-state packet. The replay checks absence of overlapping registered
windows in the supplied snapshot. Focused README searches found no earlier
packet covering this address; saved previous worker work was excluded.

The distinction from public Hyper is **consumer/data-flow attribution**, not
an assertion that Arc itself is private code. The caller has real relocated
`z_forks/hyper-fork/src/client/connect/http.rs` Locations, and the same allocation
feeds the known private override selector. A generic Arc symbol or proximity to
Hyper functions would not establish this distinction. No fresh public Hyper
crate build is claimed; exact upstream version and the full fork diff remain
open. This bounded result does not complete the whole issue's acceptance scope.

## Observations

All coordinates are original ELF VAs, not Ghidra addresses. The replay parses
actual FDE records, decodes the entire selected body and entire caller, and
retains raw bytes/disassembly, hashes, relocation fields and selected caller
instructions in `observations.json`.

* The function receives the address of an Arc allocation pointer. It tests the
  64-bit optional-field tag at allocation `+0x30`. A nonzero tag calls
  `0x2e8ac00` with allocation `+0x38`.
* Both normal and unwind paths release the implicit weak reference using
  `lock dec [allocation+8]`. Zero after decrement releases 160 bytes with a
  zero flags argument through GOT `0x64df4a0`. The unwind edge then calls
  `_Unwind_Resume@plt` at `0x63f0a50`.
* In the complete caller `0x17457f0..0x17480df`, `0x1745828` puts the address
  of state `+0x58` in R13, and `0x1745912` saves that address at state `+0x118`.
  At `0x1745f12..0x1745f1c`, this saved address is loaded, dereferenced, and
  advanced by 16. It becomes RCX at the indirect selector call `0x1745f38`.
  GOT `0x64e1408` resolves to selector `0x2e7c100`.
* The selector tests config `+0x20` at `0x2e7c141`, hence allocation `+0x30`:
  the same tag as the cleanup. Its private Location at `0x645a110` is
  `http.rs:494:21`, and its exact compressed `two matching urls` diagnostic
  is verified at `0x44be0e`. Earlier selector work established its purpose;
  the new evidence here connects allocation lifetime and destructor to it.
* The caller's normal and unwind paths decrement the strong counter of that
  state `+0x58` allocation at `0x1746b3c` and `0x1746ae0`. On the last strong
  reference, calls `0x1746b4d` and `0x1746aea` use GOT `0x64dfd80`, whose
  RELATIVE relocation resolves to the selected slow-drop function.

Inference: this is `Arc<private connector Config>::drop_slow`; the optional
field is the override-map field. Original identifier spelling is unavailable.
The 16-byte Arc header, tag offset, payload address and total allocation size
are established by comparison and caller instructions. The payload's exact
Rust type is not established by this function alone. Its callee looks like a
container destructor, but its implementation is explicitly outside this claim.

## Independent Rust and comparison

`model.rs` uses ordinary `Arc`, an independently declared `repr(C)` layout,
a 24-byte opaque dropping payload in an Option, and uninterpreted prefix/tail
words. Compile-time assertions check size 144, alignment 8, field offset 32 and
Option size 32. These fields model the established drop footprint; they do not
pretend to recover all Config fields. A custom allocator forwards the observed
size and zero flags; the payload's Drop forwards to an unresolved external
hook. No captured code enters the compiler, and no probe is linked or executed.
The standard library supplies Arc's release/cleanup implementation.

Exact experimental flags: `rustc --crate-name arc_model --edition=2021
--emit=obj -C opt-level=3 -C overflow-checks=yes`. The executable crate form
retains a function pointer in an unexecuted main. A library-form exploratory
build produced an indirect payload call and a 108-byte body; it was rejected.
Executable-crate visibility produced the 107-byte direct-call body without
rewriting instructions. These are sufficient comparison flags, not asserted
production build flags. No Cargo dependencies, downloads or lockfile are needed.

Only four actual compiler relocation fields are masked: four bytes each at
body offsets **19, 55, 95, 103**. They are respectively PLT32 payload Drop,
GOTPCREL release (normal), GOTPCREL release (unwind), and PLT32 unwind resume.
The target destinations and resolved FDE hashes are retained separately. No
operand, constant, branch or instruction outside those fields is normalized.
The external payload hook deliberately stands for a not-yet-rebuilt callee;
matching this caller does not establish transitive helper equivalence.

Controls include two fresh equal builds; separately compiled wrong allocation
size and wrong optional-field offset models; one mutation of each unmasked
byte; wrong masked displacement destinations; and shortened/extended bodies.
All negative comparisons are rejected. Static boundary records cover tag 0/1
and weak-count arithmetic at 1, 2 and u64::MAX. The last is an arithmetic
endpoint, not a claim of reachable Arc counts. Weak count zero and invalid
Option discriminants violate the modeled Rust domain. These are static
predicate/layout checks, not execution of captured code or behavioral runtime
tests. Concurrency scheduling and atomic ordering beyond the compiled body
are not independently tested.

## Replay and verification

From the assigned repository root, through `./run`:

```sh
python3 -B research/work-items/RE-001-i11388-w11n47-connector-arc/replay.py
(cd research/work-items/RE-001-i11388-w11n47-connector-arc && sha256sum -c MANIFEST.sha256)
git diff --check
```

The replay takes no arguments, authenticates #115 and the seed catalogue,
compiles sequentially into a temporary directory inside this new packet, removes
that directory, and compares results with the committed observations. Tools are
Rust 1.95.0, Python 3, pyelftools, Capstone and GNU objdump; exact versions are in
the observations. `tools/x86_115.py` is used only for static ELF/FDE/relocation
parsing, never for emulation. `offline.log` records the successful replay.
`make doctor`, `make verify`, and `make reproduce` passed (exit 0), as
recorded in `verification.log`; doctor reports exact rebuild readiness false.
`make catalogue-check` failed (exit 2) on the existing digest mismatch for
`research/work-items/RE-007-i3916-risk-tier-by-leverage/records.json`.
`baseline-failure.json` proves that file is unchanged from the supplied HEAD
and records its actual and registry-expected hashes. It was not repaired.
The full repository `make test` suite was not run; validation is the focused
static compiler replay and the repository checks stated above.

## Limits and next question

No target or generated executable ran. No new network access, source downloads,
shared edits, numerical coverage credit or full-scope gate is requested. The
payload drop at `0x2e8ac00`, allocator and unwind implementations, LSDA contents,
complete Config field types, all caller paths, public crate version and full
fork source remain open. The next bounded question is to reconstruct that
payload destructor and independently establish its concrete container layout.

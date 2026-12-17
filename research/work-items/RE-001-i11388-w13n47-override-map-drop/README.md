# RE-001 #11388 / #3929: private override-map destruction

Worker 47; network transport; Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Only this new packet changes. New authored Rust/Python/docs are MIT.
Compiler-supplied collections retain Rust's MIT/Apache-2.0 licensing.
Base commit and selection checks are in `selection.json`.

## Result

New complete-function investigation of ELF VA **0x2e8ac00..0x2e8afb9**
(953 bytes), the previously unresolved payload destructor called by the
private connector Config cleanup. No overlapping registered window was found
in the assigned snapshot. The only earlier README mention identifies this as
an unresolved next question; this does not repeat the previously compared
Arc wrapper or worker 47's 0x2e7bfc0 cleanup.

An independently authored Rust binding to `BTreeMap<String, SocketAddr>`
produces a complete 911-byte destructor. **Full native byte equivalence fails**;
no padding, truncation, instruction substitution, or coverage credit is used.
Both bodies, actual compiler relocations, and the negative result are retained.
Two fresh compilations produce identical bodies and relocations.

Interpreting the original target instructions and the independently compiled
Rust instructions produces **identical ordered deallocation traces for all
24 fixtures**. A separate, safe Rust ownership model also checks the complete
set of released pointers, sizes and flags. Eight negative controls are rejected.
This resolves the normal-path ownership behavior for the tested layouts, not
all possible trees, panic paths, helpers, or the complete issue acceptance gate.

## Observations and attribution

`inputs.json` pins the exact target digest, full selected body digest, focused
caller bytes and actual FDE ranges, and three parser/interpreter source files.
No whole registry, crate or generated catalogue is pinned. `observations.json`
contains full target disassembly, both original body streams, relocation
records, fixture inputs, ordered effects, and corruption outcomes.

The full target body decodes without gaps. Its entry is directly called from
0x2e8a292; the caller's FDE begins at 0x2e8a280 and ends at 0x2e8a2eb.
That caller tests the allocation's +0x30 tag and passes +0x38 to this callee.
The earlier packet's private-consumer attribution is freshly checked from
focused bytes: the connector at 0x17457f0 stores the Arc address from state
+0x58, dereferences it, adds the 16-byte header, and supplies the result to
selector 0x2e7c100 through GOT 0x64e1408. Its strong-release path calls the
wrapper through GOT 0x64dfd80. The selector's config +0x20 test and relocated
Location `z_forks/hyper-fork/src/client/connect/http.rs:494:21` bind the same
optional field to the private configuration. These are attribution anchors,
not new coverage claims for those callers.

New callee observations:

* Input words +0, +8 and +16 are a nullable root, height and remaining count.
* Key triples have stride 24, starting at node +0x168. Nonzero capacity
  releases the pointer at triple +8 with that capacity and flags zero.
* Parent, parent-edge index and key count are at +0x160, +0x270 and +0x272.
  Child pointers start at +0x278. Traversal descends, consumes keys, frees
  exhausted nodes, and ascends through parent links.
* Leaf allocations are released with size 632 (0x278), internal nodes with
  size 728 (0x2d8), via GOT 0x64df4a0. No value destructor is invoked.
* Null roots do nothing; an allocated empty leaf is released. Zero-capacity
  key buffers are skipped. Cold invariant failures call through 0x64df830.

Inference: this is the drop specialization of the private configuration's
`BTreeMap<String, SocketAddr>` override field. The destructor proves the
observed layout and dropping footprint; it cannot uniquely distinguish
SocketAddr from another non-dropping 32-byte value with compatible alignment.
Nor does generic BTreeMap machinery itself prove private authorship. The
**private distinction is the consumer and added configuration field**, not a
claim that the collection algorithm differs from public Rust or public Hyper.
A fresh public Hyper 0.14.16 source/build comparison remains open: no licensed
crate archive/source was found inside the assigned repository, and no network
or external directory access was used. The complete private-fork diff is not
established by this packet.

## Reproduce

From repository root (no arguments required):

```sh
python3 -B research/work-items/RE-001-i11388-w13n47-override-map-drop/replay.py
(cd research/work-items/RE-001-i11388-w13n47-override-map-drop && sha256sum -c MANIFEST.sha256)
```

Requirements: Linux x86-64, pinned rustc 1.95.0, Python 3, pyelftools and Capstone.
Exact observed versions are recorded. No Cargo dependencies or lockfile are
needed: `model.rs` uses only the licensed installed Rust standard library.
Compilation is `rustc --crate-name override_map --edition=2021 --emit=obj
-C opt-level=3 -C overflow-checks=yes -C llvm-args=--inline-threshold=600`.
The inlining flag exposes a complete single-body candidate for comparison;
it is not a recovered production flag. Earlier default and threshold-500
negative builds are recorded in `selection.json`.

The target is never executed, loaded into a native process, or linked into
Rust. The existing Python instruction interpreter reads it as data. The
compiler-produced object is interpreted separately at a synthetic analysis
base, applying only its actual ELF PC32/GOTPCREL relocations to symbolic slots.
These bindings are logged; no target instructions enter the candidate. The
release hook records effects and does not free host memory. Unexpected calls
fail closed. Allocator implementation equivalence is outside this scope.
Only the independently authored safe `oracle.rs` program executes natively.

Fixtures cover null roots, allocated empty roots, one zero-capacity key,
1/2/5/6/10/11-key leaves, 1/2/5/11-key internal roots with valid occupancy
children, and a height-two tree. Capacities span 1, 7, 31, 256 and 4096.
Keys/values are uninterpreted because dropping does not compare or read them;
no protocol or user data is used. Fixture shape/ownership is synthetic and
valid for the modeled destruction paths. The model independently visits
owned nodes/keys and checks each allocation once. Target and candidate traces
also agree in order, a stronger check than the model's sorted effect set.

Controls change the target key-capacity offset, key-pointer offset, leaf size,
internal-node size and remaining-count direction; shorten and extend the
pinned body; and compile an incorrect `[u8;16]` value layout. All are rejected.
The interpreter visits 159 of 230 decoded target instructions in these tests.
Unvisited cold paths and deeply unrolled traversal paths remain explicit gaps.
This is not native execution or an exhaustive behavior proof.

## Validation and limits

See `verification.log` for exact commands/results. Required `make doctor verify`
and `make reproduce` passed; doctor does not certify exact rebuild readiness.
The replay is also run from two different absolute isolated roots containing
only this packet, the authenticated target, and its three pinned tool sources.
No shared source, registry, imported evidence, existing packet or progress gate
is changed. `make catalogue-check` failed on stale baseline `research/catalogue/byte-coverage.json`; `baseline-check.json` confirms it is unchanged from HEAD. The coordinator's unsharded full test suite is deliberately not run.

Remaining gaps: 953-versus-911 full-extent mismatch; source-level type identity
beyond the demonstrated layout; public-Hyper comparison; allocator and panic
helper equivalence; corruption of invalid in-memory trees; native ABI and
unwinding integration; complete fork and node equivalence. The next question
is which compilation/inlining context preserves the target's extra iterator
state checks and two cold unwrap edges without altering semantics or bytes.

# RE-010 · #3912 · Typed expiry and batch cleanup

Does the collector at 0x3713300 require the [packed expiry
model](../README.md)? A Rust `Option<u64>` and a different sink
representation yield the same complete 547-byte object body and
40-byte exception table. The instruction stream cannot distinguish
those source types. The standard optimizer control locates the
remaining sensitivity to instruction order.

This action-wire comparison uses Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The fixture follows the [529-byte
experiment](../../RE-010-node115-action-recovery-collector/README.md)
at `7f44df08c61d9ed96591f4772888e38a8756c4f6`. The independent
packed comparison at `01b59647a7` and the [nested unwind
cases](../../RE-010-node115-action-recovery-collector/collector-codegen/README.md)
at `f65324ee6` were integrated at base
`be26ebf7501846b46718d75566b1fc01fa71ce9a`.
All addresses are ELF virtual addresses.

## Observations and reconstruction

The [caller trace](../../RE-005-node115-rmp-signable-chain-top/README.md)
identifies the recovery call at 0x37133b3. In the enclosing FDE,
0x3713300..0x3713523, the nonempty branch spills the chain reference at
+0x2d, loads the sink pointer, capacity and initialized length, then
computes the vault destination at +0x45. At +0x60 the loop reloads the
chain reference. It reads the nonce at +0x85 and the optional expiry at
+0x8c before storing either. The stores at +0x8f and +0x97 write the
nonce and expiry in that order. At +0xb8 the stop check precedes the
capacity test. The length update at +0x181 follows the last result store.

[collector.rs](collector.rs) keeps the exclusive allocation borrow in
the sink's lifetime, snapshots the three fields before the loop, and
updates only the length after each successful append. Append consumes
the sink. On an assertion failure the pending result and initialized
prefix have separate cleanup paths. The harness checks that the context
has expiry, nonce and vault at 0, 16 and 24. The 16-byte alignment and
field declaration order are code generation choices. They do not
establish a source type or the alignment of every native caller.

With ordinary optimization the new loop has the right length but stores
the nonce before reading the expiry. [standard.json](standard.json)
preserves the eleven differing non-relocation bytes at +0x8c..+0x96.
Disabling LLVM's straight-line vectorization with `-Cno-vectorize-slp`
reproduces the observed order. This is a per-function experiment.
The original node build flags remain unknown.

## Evidence

Change types: non-ui

Test results: [compare.py](compare.py) runs two clean builds per profile
using rustc 1.95.0, edition 2021, optimization level 3 and overflow checks.
Each passes the same 537 Rust cases. The prior instruction model regenerates
all 542 cases, including the out-of-domain tags and four abort controls
excluded from Rust. It exercises six landing pads and rejects three
instruction changes. The comparison rejects one mutation at each of 507
unmasked bytes, ten one-byte destination shifts and each of 40 changes to
the exception table. The pre-existing 128-byte prefix destructor is checked
again, including the release, resume and abort bindings.

For the nested cases the model reads the freshly bound collector and
decodes its own exception table. It uses the same prefix destructor
bytes and exception table as the earlier replay. All 801 comparisons
match the native exit reason, recovery call count, release order,
committed payload digest and exact landing addresses. They cover 122
normal returns, 473 capacity errors, 34 recovery unwinds and 172 aborts.
For example, after appending error 0 to a prefix of error 0 and success,
a recovery unwind followed by a release fault at slot 0 still visits
slot 2. A pending item that faults while the sink is full can abort
before the prefix is visited. The abort and double-unwind cases use
the instruction model only.

Proof of change: [records.json](records.json) contains the FDE, raw target
bytes, STT_FUNC length comparison, LSDA, relocation symbols and resolved
destinations. The object body equals [the previously registered
bytes](../rebuilt.hex) before applying any displacements. Of 547 bytes, 507 match directly and all 507 outside relocation
fields match. All ten fields have width four and addend −4. Rebinding
them recovers the full target body. The exception tables agree byte for
byte without normalization.

| Offsets | Kind | Node destinations in order |
| --- | --- | --- |
| +0xb4, +0x1e1, +0x205, +0x211, +0x219 | PLT32 | recovery 0x36c2050, prefix drop 0x36d1860, error release 0x36dae30, prefix drop 0x36d1860, resume 0x63f0a50 |
| +0x1be, +0x1c5 | PC32 | assertion text 0x79c49d, location 0x6467920 |
| +0x1d0, +0x1e9, +0x21f | GOTPCREL | panic slot 0x64df6b8, cleanup panic slot 0x64df4c0 twice |

The 34-byte message agrees. The source location is local to the
experiment. The node references `rayon/src/iter/collect/consumer.rs`
at line 126, column 9. The release and recovery callbacks use synthetic
payloads. Their identities, the embedded location data and whole linked
layout remain open. The result adds no registry entry,
bytes or milestone credit. The observed call at 0x37133b3 still needs
a whole-body comparison of the dispatcher at 0x36c2050.

Runtime logs: [validation.txt](validation.txt) records both source
representations, the optimization control and the nested replay. Only
independent Rust executes. From the repository root on Linux x86-64
with Python, Capstone 5.0.7 and rustc 1.95.0 run

```sh
d=research/work-items/RE-010-i3912-recovery-collector-match
python3 -B "$d/verify.py"
python3 -B "$d/typed-expiry/compare.py"
(cd "$d/typed-expiry" && sha256sum -c MANIFEST.sha256)
```

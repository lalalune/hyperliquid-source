# RE-011 #3917 · Bridge collector placement and unwind ownership on #115

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `f9da05f51bbdb6ffc24375b003743eac78660f8a`. Worker part-bridge-05.
Packet-only MIT driver and analysis. Rust library code retains its upstream terms.
No captured execution, signing, networking or gate edits.

## Question and baseline

Can other functions predict the two unresolved PC32 data fields of the
registered collector? Which frame releases the intermediate words across
the call? The seed list supplies no inferred address. The actual .eh_frame
records confirm the indexed extents. The catalogue's action-wire-domain
rows for 0x169bf30 and its caller 0x169e350 have respectively 562/602
and 507/587 raw equal bytes, with 40 and 84 bytes of relocation fields.
The caller still has 80 raw differences. No new code window is requested.

The crate has no external Cargo dependencies. lib.rs uses alloc and core
and feeds the owned word iterator through collect_remaining. token_shape.rs
projects normalization and token_word_writer.rs delegates dynamic encoding
to a callback. Neither is included by this crate root. The separate native
raw-writer packet already links a dynamic helper. The present proof concerns
the shared collector only. Prior [collector work](../RE-010-i3917-bridge-rebuild-word-collector/README.md)
resolved eight calls but retained 48 data pairs and left unwind semantics open.

## Observations and inference

The verifier removes the entire collector from its ELF view before resolving
addresses. It scans the complete rodata pool for the fresh literal and
checks RELATIVE path pointers plus all 24 Location bytes. It uses the following
packing hypothesis, chosen after inspecting this binary. The two objects
occupy the exact gaps between adjacent peer data in their respective sections.

* A four-entry signed switch at 0x47b5f0 and a five-entry switch at 0x47b614
  come from 0x169c590 and 0x169cbe0. All nine targets land on decoded
  instruction boundaries inside their respective FDEs. The intervening
  20 bytes fit one 17-byte literal at 0x47b600 and three alignment zeros.
* The slice pair referenced at 0x169b93f contains primitive and constructed.
  Its end and the next source Location referenced at 0x169cfe3 bound exactly
  24 bytes at 0x6408cd0. They match the compiler's spec_from_iter_nested.rs
  path, length 94, line 57 and column 18, including the file pointer relocation.

These brackets reduce 16 x 3 candidates to one before comparison. They give
a reproducible locality prediction, with no claim that linkers must use this
ordering. The final check uses the unchanged [domain build](../RE-005-node115-domain-separator/README.md)
at rebuilt.hex decoded offset 4110 and only the source RELA metadata.
Four disjoint helper hashes and FDEs, unique RELATIVE slots, memcpy GLOB_DAT
and the unwind PLT import supply the call destinations. All ten signed
displacements satisfy S + A - P and all 562 other bytes agree. No code is
patched or masked. Candidate for coordinator review is the two added
placement bindings at offsets 516 and 523 of node115-action-wire-domain-169bf30.
The inference depends on peer packing. This is no new first-party coverage.

## Ownership across the call

The caller's ULEB call-site table routes the word writer at 0x169e445 to
0x169e51d. That path conditionally deallocates the vector at rsp+0x18
using capacity times 32, then joins descriptor cleanup at 0x169e583.
The collector call at 0x169e49d instead lands at 0x169e580, bypassing
the word release. Both pass rsp+0x30 to 0x169dbf0 before resuming unwind.
The caller copies the word pointer and capacity to iterator offsets
0x70 and 0x80 relative to rsp+0x48. Inside the collector the allocation
error and overflow panic calls alone have a nonzero landing pad, 0x169c15b.
It checks the pointer and capacity, scales by 32, calls the same sdallocx
slot and resumes. This establishes the static cleanup responsibility transfer.
Whether an error aborts or unwinds at runtime remains open. The verifier
checks direct branch boundaries and the two peer switches, without claiming
exhaustive indirect control flow, personality or allocator equivalence.

## Evidence

Change types: non-ui

Test results: make doctor passed. make verify failed on the unchanged base
with “Packet file digest mismatch: src/node115-agent-erase-state/nonce.rs”.
The isolated offline tests passed on Linux x86-64, Python 3.12.3, Capstone
5.0.7 and rustc 1.95.0. Run from repository root with the target materialized.

```sh
set -e
p=research/work-items/RE-011-node115-part-bridge-05-proof
bash "$p/build.sh" >work/b5-replay.log 2>&1
grep -E '^test (tests::|result:)' work/b5-replay.log | diff -u "$p/tests.txt" -
python3 "$p/verify.py" >work/b5-replay.txt
diff -u "$p/offline.txt" work/b5-replay.txt
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Three tests cover independent output, byte boundaries and capacity units.
Six rejection controls remove each candidate, substitute duplicate objects,
corrupt a real LSDA landing offset into an instruction and truncate the caller
table. The fresh ThinLTO driver links the actual lib.rs through the prior MIT
allocator adapter for static inspection only. Its 600-byte body differs in
extent from 602, so no aligned comparison is claimed for it. The earlier
minimal 606-byte mismatch also stands. The first local build emitted a
128-byte host path. The reproducible build remaps the sysroot source prefix
to the compiler commit before comparing data. Both code excerpts and RELA
fields are in offline.txt. Integration tests and hosted CI remain unrun.

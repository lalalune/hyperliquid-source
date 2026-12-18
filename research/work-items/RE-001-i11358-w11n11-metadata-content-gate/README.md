# RE-001 / #11358 / #3929: indexed metadata content gate on startup

Worker 11; component node-runtime, with the configuration/state-restore consumer.
Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base and coordinator reference: `d448906aa8ddf1433cf75a57e8d4757c278f0a54`.
All new source is independently authored MIT. Only this new packet is changed.

The new Rust function reconstructs the **normal-return contract of
`0x57c3920..0x57c3a51`**, the indexed-content adapter used by the metadata
validation path. It accepts the NodeMetadata content tag, moves the index and
40-byte payload into their distinct output positions, propagates decoder
errors, and releases owned content on the rejection arm. The underlying
Serde decoder and allocation/drop helpers are explicit injected boundaries.
This is not a complete JSON parser or a production startup integration.

Before this work, searches found this address in residual FDE ledgers, a
Serde name-array census, and generic unwind-call tables, but no reconstructed
function or registered byte window. `prior-address-references.txt` retains
those matches. The existing indexed-document reader in
`src/node-runtime/src/artifact/metadata.rs` uses Serde and a source-owned
64-KiB envelope policy. It does not establish this adapter's native error
routing, index placement, or rejected-content cleanup. No existing packet is
restored or modified; the previous worker's exhaustion-object work is unrelated.

## Genuine configuration-to-state path

These are existing observations revalidated by focused, **static-only**
replays in this packet's logs, not new credit for those functions:

1. The [mode-2 route](../RE-012-node115-nonvalidator-mode2-startup-route/README.md)
   follows the run-non-validator tag through executor `0x2ae41e0`, mode byte 2,
   poller `0x2aeaef0`, and startup future `0x2af0660`. Mode 2 polls `0x2af45f0`.
   It does not take the separate `0x2b41b70` / `0x3c12800` local-file loader.
2. The [configuration input trace](../RE-012-node115-startup-join-input-sources/README.md)
   binds `GossipConfigInner.chain` at +0x42, through the constructor's clone,
   to gossip future `0x2ad7140` field +0x959. Its peer-result vector, height,
   and other records have a distinct producer, `0x2b67e50`; the vector feeds
   a decoding thread. Nothing here runs that thread or contacts a peer.
3. The [joined-state provenance](../RE-012-node115-joined-state-provenance/README.md)
   binds a selected successful join result's +8 to the box returned by builder
   `0x3c13610`. The outer result carries that pointer at +0x30; startup carries
   it at +0x380. These are different layouts, not interchangeable offsets.
4. Before engine construction, the mode-2 caller invokes `0x595aff0` with
   the restored state's +0x18 word. The named `node_metadata` cache path and
   version equality are already established by
   [worker 21's metadata gate](../RE-001-i11358-w21-startup-metadata-gate/README.md).
   New excerpts here bind that checker directly to wrapper `0x50d9c50`,
   then adapter `0x57c3920`, and back to the version comparison.

The path is conditional on the prior packets' normal-return, ABI, aliasing,
resume-state and successful-result assumptions. The configuration parser,
peer acquisition, checkpoint row selection and full state deserialization
are not reconstructed by this packet. It does not prove an unconditional
end-to-end startup or close #11358/#3929. In particular, it does not relabel
an offline dry run as the target's startup path.

## New static observations

Addresses are linked ELF VAs. The adapter has a parsed `.eh_frame` extent of
305 bytes, with gap-free linear Capstone decoding and a normal RET at
`0x57c3a35`; its remaining instructions include exception cleanup. An FDE
alone is not ownership evidence. The name, field table, calls and consumer
provide the role evidence below. `measurements.json` contains full adapter
instructions, selected contextual windows, containing FDEs, whole-window
hashes, call targets and field relocations. `adapter.objdump.txt` is a second
GNU disassembly of the full extent.

| Observation | Exact support |
| --- | --- |
| Struct request | `0x57c392f..0x57c3950`: name at `0x935f75`, length 20, `IndexedArtifactSerde`; two fields through `0x64b0998` |
| Field order | RELATIVE pointers at `0x64b0998` and `0x64b09a8`: `hyperliquid_index` (17), `c` (1) |
| Decoder boundary | Direct call `0x57c3950 -> 0x4d51ec0`; output scratch begins at stack +0xb8 |
| Decoder error | Full-width tag comparison to 7 at `0x57c3965`; output tag 1 and scratch +8 error handle are written, with no local cleanup |
| Accepted content | Full-width tag comparison to 2 at `0x57c39a5`; scratch +0xb0 becomes output +8 (index); scratch +8..+0x30 becomes output +0x10..+0x38 (40 bytes); output tag is 0 |
| Content identity | Context `0x57c3e2b..0x57c3e78` requests `NodeMetadata`, sets R14D=2, and selects the 40-byte successful copy at `0x57c40b3`; `0x57c40ce` stores that tag |
| Rejection | All other tags call `0x4fb4000` with the 15-byte text `invalid content`, and store returned error with output tag 1 |
| Owned rejected content | `0x57c39f0` compares **R14D**, not R14, to 5; scratch +0x18 is tested with NEG/overflow. Exactly `1<<63` calls `0x5245460` on scratch +0x20; zero skips release; otherwise slot `0x64df4a0` receives pointer scratch +0x20, size `40 * capacity` modulo 2^64, and EDX=0 |
| Exception path | `0x57c3a36..0x57c3a51` calls `0x57d7560` on the staged decoded value, then `_Unwind_Resume`; not implemented in Rust |

The stack arithmetic is independently reviewable: scratch starts at +0xb8;
its first two words move to +8/+0x10, the following 0xa0 bytes to +0x18,
and its final index word is read from +0x168. Thus the capacity tested at
stack +0x20 came from scratch +0x18. The nested drop starts at stack +0x28,
i.e. scratch +0x20. This prevents mistaking the payload or index for a capacity.

The wrapper calls the adapter at `0x50d9f55`. It preserves the index separately
and copies the final payload word to output +0x30 at `0x50d9fc4`. At
`0x595b0fa` the checker reads decoder output +0x30 and compares it to the
saved restored-state version at `0x595b108`. The optional wrapper index
comparison and all earlier authentication-related helpers are outside scope;
none is implemented, invoked, or analyzed here. Startup passes ECX=0 to
that wrapper, as the captured caller shows.

Inferences: `IndexedArtifactSerde` specialized to NodeMetadata is a useful
role name, not a recovered original Rust symbol. The tag-5 capacity/pointer
pair is interpreted as owned artifact storage from the release call and
prior content-codec schema evidence. Its allocator and drop internals remain
unknown. The 40-byte content is kept opaque in Rust; the consumer establishes
that its final word supplies the startup version, without needing to inspect
or compute the other content bytes.

## Independent implementation and comparison

`adapter.rs` is one std-only Rust source file, compiled directly with pinned
rustc 1.95.0, edition 2024, `--test -C opt-level=2`. No Cargo graph or dependency
lock is invented. It calls a helper trait for deserialization, error creation,
nested drop and release. Synthetic pointer values are only recorded by mocks;
no memory is freed through them. The nested callback receives a safe slice
starting at the native pointer displacement; its slice length does not claim
a native object size.

Eight tests compare Rust results and ordered callback traces to expectations
from the pinned branches and copy offsets. They cover index boundaries,
every one of the 320 payload bits, unchanged error handles, wrong content,
zero/nonzero/sentinel capacities, release size and ordering, the low-dword
cleanup comparison, and ignored success storage. Out-of-enum tags and
impossible capacities only pin arithmetic and comparison widths; they are
not evidence that valid input can create those native values.

Eight separately compiled source mutants must fail: changed accepted tag,
changed error tag, wrong index offset, shifted content, full-width cleanup
comparison, 32-byte rather than 40-byte element size, release on zero capacity,
and omitted nested drop. `test-results.json` retains actual baseline and
failure output. Static controls flip the first byte of each recorded
instruction and submit the changed window to the same frozen disassembly/hash
checker; each must fail. These are evidence-integrity controls, not native
behavioral tests.

There is no native execution, instruction emulation, byte transplantation,
compiled-body equivalence claim, normalization mask, or whole-ELF comparison.
All normal-return branches of this adapter are modeled **relative to returning
helper contracts**. Helper parsing/errors, allocator effects, ABI layout of
Rust Result, exact panic/unwind behavior, and invalid native memory are not.
The captured exception path is preserved as an explicit gap. A standalone
Rust build is not source/binary equivalence or full deserializer closure.

## Reproduce and checks

Run at repository root on the assigned Linux checkout:

```sh
p=research/work-items/RE-001-i11358-w11n11-metadata-content-gate
python3 -B "$p/replay.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-012-node115-nonvalidator-mode2-startup-route/verify.py
python3 -B research/work-items/RE-012-node115-joined-state-provenance/verify.py --target artifacts/node/115/hl-node
python3 -B research/work-items/RE-012-node115-startup-join-input-sources/verify.py
make doctor verify
make reproduce
make test catalogue-check
git diff --check
```

The new replay takes no required arguments, authenticates the target digest,
checks FDEs, resolves schema relocations, compares frozen static records and
runs authored Rust tests/mutants. Temporary compiled files stay in a private
subdirectory of this packet and are removed automatically. `--record` is the
explicit evidence-refresh operation; ordinary replay does not rewrite records.
Tool versions/options are in `tools.json`. Logs and final outcomes are in
`validation.json` and the adjacent command logs.

The initial replay failed closed on an excerpt ending mid-instruction at
`0x595b111`; `initial-replay-failure.log` is retained. Inspection corrected the
exclusive end to `0x595b112`; no failed extent is used in the final evidence.

No completion gate, registered byte-window credit or numerical reconstruction
credit is requested. Next: recover the normal and unwind contracts of the
`0x4d51ec0` indexed-struct decoder, including missing/duplicate fields, before
replacing the injected decode boundary or claiming complete startup parsing.

Final check results: doctor, initial verify, reproduce, all three focused path
replays, and the new Rust/static replay passed. `make catalogue-check` fails
on the existing byte-evidence digest for
`research/work-items/RE-007-i3916-risk-tier-by-leverage/records.json`;
`validation.json` confirms that file is byte-for-byte unchanged from HEAD.
`make test` was explicitly stopped after progressing into unrelated ABCI
tests; its partial raw log is retained as `repository-test.log.gz`. No full
repository-suite pass is claimed. No existing evidence was changed to repair
the catalogue failure.

GNU disassembly and prior-reference text have trailing line whitespace removed;
instruction encodings and operands are unchanged. The initial staged whitespace
check found those raw-tool trailing spaces; the corrected staged check passes.

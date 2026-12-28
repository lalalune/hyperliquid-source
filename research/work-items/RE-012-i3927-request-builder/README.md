# RE-012 #3927 · Shared request builder at 0x38d9c60

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial source base `dbdb28e3b0ddecf39bb609691be512d055fe3d7a`.
Static comparison of the entire 636-byte FDE ending at 0x38d9edc.
No signing, private inputs, native node execution or network calls.

## What consumes the runtime builders' 288-byte argument?

The [three builders](../RE-012-node115-node-runtime-builders-wave23/)
pass the argument by value at 0x5a70c9e, 0x5a70d3e and 0x5a70e01.
Slot 0x64e6c60 resolves to this function. The [checker](verify.py)
also checks the opcodes, displacements and enclosing FDEs for nine
sites in four more callers. [records.json](records.json) lists all 12.

The [CLI analysis](../RE-012-i11358-send-signed-action/) identified the
nonce and expiry policy. This comparison adds a full layout and two
different owners during unwind. The return slot has 360 bytes. The
probe assumes initialized input storage wherever it reads a field.
The concrete action, provider and signature types remain unknown.

| Field | Argument | Result |
| --- | --- | --- |
| Nonce | tag at 0, payload at 8 | +0x148 |
| Action | +0x10, 240 bytes | +0x10 |
| Provider | +0x100 | passed to helper in R8 |
| Optional vault | +0x108, 21 bytes | +0x150 |
| Network flag | +0x11d | passed to helper in EDX |
| Expiry | computed | tag at 0, payload at 8 |
| Helper result | 72 bytes returned through memory | +0x100 |
| Initial state | constant zero | +0x165 |

A nonce tag of 1 selects the input word. The other arm calls 0x15064f0.
After 0x36c3000 returns true, the code reads UTC, clamps milliseconds
at zero and adds 30,000. A false result skips the clock and clears the
expiry tag. The helper through slot 0x64e8ed0 receives the action and a
context containing expiry, nonce and optional vault. It stays opaque.

The FDE's exception table sends failures at the nonce, classification
or clock calls to +0x25e. That path releases the action at rsp+0x188.
The later helper's landing pad at +0x246 releases rsp+0x98 instead.
Both calls resolve to 0x38f74f0. Failure during either release has its
own panic-in-cleanup edge. Successful completion moves the second copy
into the result. No inactive payload or padding value is inferred.

## Build and ownership

[compiler.py](compiler.py) uses the existing offline dependency lock
for Chrono 0.4.38. Rust 1.95.0 emits a 633-byte baseline, retained with
its relocations and unwind record. The compiler also emits LLVM IR.
The following choices reproduce the 636-byte body with LLVM 23.1.5.

* Load the fractional second with the other two clock words. All three
  belong to the same private UTC result.
* Read the action for classification and the second copy from the input.
  No intervening write reaches it. Keep the first owned copy for the
  early cleanup. Give the probe's release delegate internal linkage.
* Within each aggregate emit the independent stores in construction order.
  Move each address computation with its store. No fields overlap.
* Compile the fresh-nonce caller in the same object. Without this caller,
  LLVM added four trailing DW_CFA_nop bytes to the last frame. The
  comparison here retains all frame padding. The caller itself gets no
  comparison credit.

The lowering requires an exact input IR digest and reads no target bytes.
It does not recover the original build settings. The placed body has 590
equal raw offsets, 588 of 588 equal outside the 12 RELA fields, and
636 of 636 equal after placement. All fields start at zero with addend
−4. S + A − P uses the checked symbol or slot for S. No masks.
CIE, CFA, personality, range, LSDA and types agree under the repository
unwind comparison. Callee bodies are outside the claim.

The [ownership review](../RE-001-node115-function-owners/slice1-lower-unregistered-unknowns.tsv)
has no original source location and records several caller components.
We count this function once under node-runtime based on the three
runtime callers and the [CLI implementation](../../../src/hl-node/src/send_signed.rs)
of the same expiry policy. Consensus also uses it. The original crate
remains undetermined. No milestone gate changes.

## Evidence

Change types: non-ui

Proof of change: Run `python3 -B research/work-items/RE-012-i3927-request-builder/verify.py`
from the root to compare [model.rs](model.rs), [compiler records](records.json),
[placed output](placed.bin) and the [shard](../../byte-windows/node-runtime-request-builder.json).
Use `--write` to regenerate them. The [controls](../../../tests/test_node_runtime_request_builder_115.py)
reject modified IR, each changed addend, an exchanged helper, a changed
expiry constant and extra CFA or LSDA bytes.

Test results: See the exact revisions, environment, commands and results
in the log. Combined verification encounters a digest mismatch in another
component before the full suite.

Runtime logs: [Offline comparisons and tests](offline.log).

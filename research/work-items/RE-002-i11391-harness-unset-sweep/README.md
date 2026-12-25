# RE-002 / #11391: 36 harnesses built again without `codegen-units = 16`

- Component ID: `foundation` (build provenance, build plan field `profile.codegen_units`).
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Status: diagnostic. Static analysis only: the harnesses are compiled and parsed, never run. Nothing
  was downloaded; missing crate archives were copied from other project machines and each was checked
  against the SHA-256 in the `Cargo.lock` that asks for it. No harness of another packet was edited and
  no byte window is registered here.

Node #115 was built without a `codegen-units` setting
([unset codegen-units](../RE-002-i11391-unset-codegen-units/README.md)), while many committed harnesses
set 16. This packet asks which functions of #115 those harnesses gain or lose without the line.

## Reproduction

```
p=research/work-items/RE-002-i11391-harness-unset-sweep
python3 -B $p/sweep.py WORK SOURCES all   # SOURCES: cargo directory source for all lock files
python3 -B $p/report.py WORK/out          # records.json, results.json
python3 -B $p/verify.py [WORK/out]        # controls; with WORK/out: a new sweep gives the same records
```

`harnesses.json` lists the 40 harnesses that set 16, have tracing-core in their lock file and whose
crates we had. rustc 1.95.0, each harness with its own documented flags. Three variants:

- `as_is`: the committed files.
- `unset`: every `codegen-units` line deleted.
- `own`: no setting for the dependencies; the harness's own packages keep the number they had.

A function of #115 (32 bytes or more) counts when its body, with call targets and RIP displacements
masked, occurs in the linked harness.

## Result

36 of 40 were built in all three variants. `results.json` has every address, by crate.

1. **With `own`, no harness loses a window that its packet registered.** Of 120 such windows this method
   finds 80 in the committed builds, and the same 80 in the `own` builds. It cannot say anything about
   the other 40, which it does not find in either.
2. **With `unset`, 8 harnesses lose 12 of their own windows:** abci-tx-envelope-clone,
   alloy-rpc-transaction-serialize, anyhow-hyper-error-object-drop, p18-staking-link (2),
   alloy-envelope-length, alloy-eip4844-signature-hash, p12-alloy-bloom-json (4) and
   signed-typed-tx-drop. The harness crate is small, so rustc joins its units, while the crate of #115
   that it stands for is large. That crate needs a number of its own; its dependencies do not.
3. **One function of #115 that no window covers now matches:** `0x2f1e760..0x2f1e9a8` (584 bytes),
   `jsonrpsee_types::error::ErrorObject::owned`, in the harness of
   `part-vendored-crates-14-jsonrpsee-batch-harness-b`, with `unset` and `own`. This is a masked
   match only; relocations and callees are not checked and nothing is registered.
4. Other gains with `own` were registered already from other builds. In crates' own code they are mostly
   serde_json (13 harnesses), const-hex (12), tracing-core (12) and serde (10). 16 harnesses do not
   change at all.
5. Losses with `own` are nearly all bodies of `core`, `alloc` and `std`, which any crate of a build can
   emit, so they do not show whose setting matters. The exceptions are the `Drop` of once_cell's `Guard`
   (12 harnesses, `0x5baaef0`), one function each of http and jsonrpsee-types, and three functions of
   alloy-request-readers whose symbol names no crate.

## What stays open

- Why once_cell's `Guard::drop` matches only with an explicit 16. The same function is lost in the
  [hl-node build](../RE-002-i11391-hl-node-link-layout/README.md) without the setting.
- Four harnesses were not built. `i3922-forwarder-module-new` and `i3922-jsonrpsee-response-drop` need a
  generated `hyper-fork` directory, `i3922-block-overrides-readers` a source file outside its directory
  that the copied tree lacks, and `alloy-header-clone` does not link.
- `RE-002-i3922-ethers-wallet-error-drops` and `RE-002-node115-ethers-signers-error-debug` are not in the
  list, because 15 of their crates are missing here.
- Which windows a packet owns is read from the registry, so `results.json` belongs to the registry of the
  commit that added it. `records.json` does not depend on it.

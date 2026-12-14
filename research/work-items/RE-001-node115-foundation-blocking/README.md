# RE-001 · Conditional blocking at base/src/u.rs:531

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis and offline execution of independently rebuilt code only. No captured executable ran.

## What selects the runtime path?

The 51 FDEs in the [Foundation location survey](../RE-001-node115-foundation-closure/README.md) associated with this site include larger callers. This packet isolates 20 dispatch bodies with three capture layouts. [The implementation](../../../src/node115-base/src/blocking.rs) takes the runtime adapter as an argument so Foundation can still build offline without a runtime. [The replay](lib.rs) supplies Tokio's `task::block_in_place`. The adapter closure keeps the tracked location at the call to Tokio.

* At `0x5486046` and `0x2bb37fa`, callers load mode 1 before calling `0x4e45a30` and `0x26a21b0`. At `0x5861cde` and `0x58613de`, two callers forward a register. The dispatchers test all of EDX, or ECX at `0x4e48ee0`. The unsigned mode type describes the observed zero test. Its nominal type and possible application values are unknown.
* At `0x4e45a3f` zero branches directly to work. Otherwise the caller passes two initially clear flags and the `base/src/u.rs:531:9` location to `0x5aa1020`. A returned error triggers the panic path. On success a clear first flag skips suspension. Both direct paths reach the same operation at `0x4e45ac9` as the suspended call at `0x4e45b69`. The paths are mutually exclusive.
* The entered path saves the budget, clears its first byte at TLS +0x44 and sets the runtime state at +0x46 to 2 for the duration of work. The normal return restores state, then invokes `0x5cfa9d0` for worker and budget restoration. The unwind path uses the reset destructors at `0x5cfeb40` and `0x5ce9880`. The accessor maps to the 80-byte Tokio context, offset -0x1130 from the thread pointer. The TLS initializer, worker metrics panic vtable, locations, imports and GOT targets are checked separately.
* Fourteen callers reach 510-byte scheduler checks. The verifier checks each caller's location and direct call. Seventeen isolated dispatchers instead call 1,169-byte routines. For example, `0x5a9fe85` selects the 65-byte current-thread error at `0x93bdd4` for state zero without a worker. State 2 bypasses suspension, including nested calls. The larger setup bodies remain unmatched.

## Comparison boundary

Ten 534-byte windows forward an indirect reference with a zero argument, nine 538-byte windows pass an aggregate and one 556-byte window forwards a reference and a two-word value. All 20 complete FDEs qualify, with 8,545 of 10,738 bytes raw equal. The closure bodies are opaque. Their two destinations must agree and match the per-instance addresses in [verify.py](verify.py). The probes model passing conventions only. They do not recover the concrete types or claim the called operations.

Twenty-three new dependency windows add 8,156 bytes. Twelve already counted bodies are checked separately. Each source extent comes from a full rustc FUNC section. Only compiler relocation operands and the reviewed GOTTPOFF initial-exec to local-exec rewrites are normalized. Every displacement is retained with its resolved value. [Records](records.json) and [raw rebuilt bodies](rebuilt.hex) contain both sets. Matching local bodies do not establish recursive equivalence. Worker handoff, further drop glue, the other 31 enclosing FDEs, application wiring and full Foundation identity remain open.

## Replay

Rust 1.95.0, release, overflow checks, PIC rlib, four codegen units and ThinLTO. Tokio 1.53.1 is a comparison candidate. Target paths identify the vendor directory without a version. All dependency versions are locked. Multiple instantiations affect inlining. Dependency builds use 64 units and 8 units separately. The latter supplies the 120-byte runtime reset, which was 119 bytes with 64. The 445-byte scoped reset was 440 bytes with 8. No single linked image is asserted.

```sh
p=research/work-items/RE-001-node115-foundation-blocking
for rep in a b; do
    out=work/foundation-blocking-$rep
    bash "$p/build.sh" "$out"
    python3 -B "$p/verify.py" "$out"
done
cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml --test blocking
```

[Offline validation](validation.txt) covers direct mode, nonzero high bits, error propagation, no runtime, rejection on the current-thread executor, nesting and restoration after unwinding on a worker. The verifier also mutates context, opcodes, displacements and TLS relaxation bytes.

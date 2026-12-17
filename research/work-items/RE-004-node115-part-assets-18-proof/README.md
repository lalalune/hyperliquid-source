# RE-004 #3908 · PDI vector allocation in node #115

Linux x86-64, assets, part-assets-18. Base 1ea8993f74015a72e62f4db038bac89fd5754044.
Target artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Independent MIT Rust. Non-UI change.

## Question and result

Does the integrated Pdi::perp_range represent both allocation size failures
through its existing fallible interface? On the base with the new test alone,
Vec::with_capacity panicked at 2^60 entries (baseline.log). The integrated
method now uses PdiRange from its existing node115-quantity-preparation-adapter
dependency, then try_reserve_exact before consuming the checked iterator.
This connects the previously separate streaming contract in
RE-004-node115-pdi-range to the actual vector API. No dependency changes.

## Observations

The verifier parses .eh_frame and disassembles both complete FDEs with
Capstone, checking local jump destinations in the 312-byte callee.
The 2,585-byte dispatcher at 0x2913750 calls 0x22b3160 at 0x2913ee4.
SUB and CMOVB give n = max(end - start, 0). At 0x22b318a the shift
by 61 detects high bits lost in 8*n. The unsigned comparison at 0x22b319b
also rejects byte counts above 0x7ffffffffffffff8. The first rejected n
is 2^60. At 2^61 even a wrapped byte count of zero takes the error edge.
For 2^60 - 1 the interpreter reaches the allocation stub with 2^63 - 8
bytes. Its scripted null result takes the separate alignment-8 error path.
No large allocation is performed in this check.

The loop at 0x22b31f0 multiplies by 10000 with JO, then compares the
formed sum against the product with JB. The comparison detects carry
because start + iteration stays below end. The final valid ID can equal
u64::MAX. A later carry can follow earlier stores.

## Comparison and limits

offline.log records raw instruction excerpts and the Rust differential.
The existing tools/quantities_dispatch115.py bounded interpreter reads
the authenticated bytes with synthetic memory and stubbed helper calls.
Its Python range model is unused. The verifier compiles a temporary stdin
driver against the real Cargo rlib. All 57 cases agree on returned IDs
or failure (23 successes, 18 size, 10 addition and 6 multiply failures).
In-memory single-bit corruptions change the shift from 61 to 57 and
stride from 10000 to 10001. The first loses the maximum-size allocator
call and the second changes all four IDs of the control.

PDI and vector names are inferred. Error helper calls project to None,
including loss of a partially built prefix. The log's panic labels are
interpreter stops. Actual unwinding, allocation success, host exhaustion,
allocator internals and original ABI remain outside the claim. Only
the stub probes the largest admitted size. No captured execution, byte
identity candidate, registry change or gate credit.

## Replay from root

The first Cargo test command produced baseline.log on the base with only
the regression file added. tests.log retains the final suite summaries,
including two existing crate-root attribute warnings. The verifier prints
its tool versions and checks the target digest before interpretation.

```sh
make doctor
make verify
cargo +1.95.0 test --offline --locked -j2 --manifest-path src/node115-assets/Cargo.toml --target-dir work/a18/target --test pdi_range_115
cargo +1.95.0 test --offline --locked -j2 --manifest-path src/node115-assets/Cargo.toml --target-dir work/a18/target
q=research/work-items/RE-004-node115-part-assets-18-proof
python3 -B "$q/verify.py" >work/a18-replay.log
cmp "$q/offline.log" work/a18-replay.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

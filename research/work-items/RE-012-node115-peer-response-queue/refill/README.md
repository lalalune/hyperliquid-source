# RE-012 #3927 · Empty peer queue replacement

Node-runtime Linux x86-64 #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working base 32f95ac2a86f427f3beec24e8a7fd61ada2204a0.
Independent MIT Rust in src/node115-peer-queue/refill.rs with existing Cargo.lock.

## Evidence

Change types: non-ui

Proof of change: Previously draw_with returned None without a replacement
operation. refill_and_draw models one normal continuation from 0x2cc4dbe.
Both direct reset edges reach 0x2cc48e0 with length zero. Even the
nonzero length branch clears it. The latter is tested defensively without
claiming it occurs in normal schedules. The head store at state+0xc8
precedes a fresh read through state+0xe8. Initialization saves object+0x10
there, so +8 and +16 address the same pointer and count fields used at
0x2cc20ef. This proves field identity subject to stable state, without
assuming immutable contents. The end address scales count by four.
0x2cc4905 passes this range to the [verified append helper](../append-link/README.md)
even for zero length. The next instruction joins the [draw path](../draw/README.md).
Empty replacement bypasses swaps and returns to 0x2cc49ef on normal TLS
and release results. There is no current-key write on that branch.
The API yields None there to expose another round of caller side effects.

Test results: 17 tests each in debug and release. Across 1,768 cases the
physical head, allocation reuse when sufficient, ordering and remainder
are checked after self swaps. A separate empty retry uses the real Rust
sampler with four words remaining for two swaps. Eight mutated instruction
operands failed the static checks.

Runtime logs: [offline.log](offline.log) records versions, FDEs and
image VA bytes (file offset VA minus 4096), [test.log](test.log)
omits timings. No captured execution, normalization, compiled registration
or gate claim. Assumes valid slices, successful allocation and ordinary
callee preservation. Time, logging, TLS, unwind and indirect resumes remain open.

## Reproduce

Run from repository root at this change.

```sh
q=research/work-items/RE-012-node115-peer-response-queue/refill
python3 -B "$q/check.py" | diff - "$q/offline.log"
bash "$q/../draw/test.sh" | diff - "$q/test.log"
cargo clippy --offline --locked --all-targets --manifest-path src/node115-peer-queue/Cargo.toml -- -D warnings
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

Next compare the complete initial collector at 0x2360050.

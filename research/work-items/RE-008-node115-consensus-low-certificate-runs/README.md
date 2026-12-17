# RE-008 #3926 · Last signer row in the lower certificate readers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `51380396669285a5593aaed6525116922d3c9dec`. MIT Rust in main.rs.
All ranges are half-open ELF virtual addresses. Static analysis only.

## Findings

Which complete compactors run after certificate row decoding, and which row survives?
The registered Option<Qc> reader calls 0x2e3c2e0 at 0x232b3e6. The second reader
calls the same QC reader at 0x2e3c700 before decoding its own vector. This and
the two distinct vector strides support the QC and TC labels. Labels and payload
types are inferred. See [the earlier QC reader](../RE-008-node115-consensus-qc-reader/README.md)
and [batch 25](../RE-008-node115-consensus-identity-batch-25/README.md), which
compared the 96-byte specialization but left ownership open. Both intervals
were absent from the registry on the base commit.

| Reader | Vector read | Short sort | Call site | Matched compactor | Raw equal |
| --- | --- | --- | --- | --- | --- |
| QC 0x2e3c2e0 | 0x232d270 | 0x26c75f0 | 0x2e3c4b0 | 0x2318520..0x2318713 | 499/499 |
| TC 0x2e3c6c0 | 0x232c8a0 | 0x26ca5e0 | 0x2e3c83f | 0x2319ad0..0x2319d4f | 639/639 |

Both leaf functions compare the first 16 and next 4 bytes, swap the later
equal row into the retained slot, copy distinct rows forward and update the
length at vector offset 16. The payload is opaque. Each adjacent signer run
retains its last full row, even when the payload differs. The readers reload
the length before the unsigned inclusive 64 test at 0x2e3c4c4 and 0x2e3c856.
A duplicate can therefore move 65 decoded rows to the 64-row ring branch.
This says nothing about validity of the retained signature or wire ordering
on the long-sort path.

## Reproduction

From the repository root with Rust 1.95.0, GNU binutils, Python 3 and the
vendored allocator's native C build prerequisites, run

```sh
p=research/work-items/RE-008-node115-consensus-low-certificate-runs
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py" --rebuild
CARGO_HOME="$(mktemp -d)" CARGO_TARGET_DIR="$PWD/work/cargo-test" cargo test --offline --locked --manifest-path "$p/Cargo.toml"
python3 -m unittest discover -s tests -p test_consensus_low_certificate_runs_115.py -v
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

The two isolated linked builds use edition 2021, ThinLTO, 16 codegen units,
opt-level 3, checked overflow and tikv-jemallocator 0.6.0. The comparison uses
whole nm symbols and decoded .eh_frame ranges. Both ELFs have zero relocation
sites in the selected functions. Neither leaf calls out, accesses RIP-relative
data or branches outside its body. No placement, masks or byte substitutions.
The archive is the two compiler outputs concatenated in increasing size order.
Rebuilding with one codegen unit during exploration changed the loop layout.
Removing the swap in the final harness inlines the compactors and eliminates
both matches. The verifier checks the entire mutant ELF for either original body.

## Evidence

Change types: non-ui

Proof of change: [records.json](records.json) binds the two reader chains and
complete linked functions to 1,138 raw-equal bytes. The custom keep-last
closure is inlined in each Rust Vec specialization.

Test results: [offline.log](offline.log) includes the two builds, keep-first
control, all 1,138 single-byte mutations, and Rust and Python tests.

Runtime logs: [offline comparison and test output](offline.log). Only
project-authored tests and build tools ran. No captured process ran.

No gate change. Full reader code, shared callers, long sort, signature checks,
unwind program equivalence and component ownership remain open. Next compare
the reader's representation selection with the ring and tree builders.

### Replaying in a different checkout

The original record includes Rust's full mangled names. Rebuilding with
another absolute path to the vendored crates changed the final 16 hex
digits of the two symbol hashes and the executable digest. The code bytes,
lengths and FDE coordinates remained equal. Replay requires the complete
Vec::dedup_by prefix, a valid compiler suffix, and identical full symbols
across the two clean builds. Only the suffix may differ from the original
build's name. See the second comparison in offline.log.

### Registry reconciliation

While this packet was under review, upstream commit 166a594cb0 registered
these exact ranges as node115-xcopy-2318520 and node115-xcopy-2319ad0.
Their target hashes agree with both independent compilations here.
The upstream entries retain their original attribution. This packet adds
the direct reader evidence and isolated keep-first counterexample with
zero additional registered bytes for either compactor.

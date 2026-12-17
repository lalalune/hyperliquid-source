# RE-006 #3915 · part-orderbook-02 · per-ID cancellation routing

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base inspected and tested with source changes at
`8bfb832d39260c14121e8cb9d18e0cb0d185b0b3`. The log pins both Rust files.

## Observations

The existing standalone crate uses only std. In lib.rs, append filters ring
records and collect returns a duplicate-preserving stream. The earlier
RE-001-node115-post-broadcast-targets packet stopped there. Its caller loop
loads an ID into RDX and calls 0x2d32de0 at 0x2d354a5 before advancing by 8.
Neither lead appeared as a start address in the seed or byte coverage search.
The separate RE-001-node115-loc-edge-2d33126 packet identifies the
clearinghouses.rs location on the bounds edge.

The new cancellation.rs starts with the returned snapshot from 0x2d2c6e0.
The output pointer is rsp+0x10 in the caller. Producer stores include
zeroing both leading qwords at 0x2d2c847, writing (0,1) near 0x2d2cddb
and writing outer 1 at 0x2d2ccdd. A dword equal to 1 leads through
0x2df6730 and reason handling to the epilogue without dispatch. Otherwise
two 16-byte copies from rsp+0x18 and +0x28 to +0x90 and +0xa0 establish
the following offsets relative to the returned snapshot.

| Bit 0 at +8 | Selected unsigned qword | In-range call |
| --- | --- | --- |
| clear | +32 | 0x2a81140 |
| set | +16 | 0x2a81a70 |

The first test controls CMOVNE. The second controls JE after 0x44e0810.
Both helpers receive rsp+0x98 in RSI and the computed entry pointer in RDX.
R12 preserves original R8. JAE at 0x2d32f63 rejects index >= [R12+0x7d0]
and reaches the unwrap message. Fallthrough uses [R12+0x7c8] + index*1296.

## Interpretation and limits

For unsigned x and multiplier m, the high product shifted by 11 gives
floor(x*m/2^75). Since 10000*m = 2^75 + 432 and 432*x < 2^75 over u64,
the excess is less than 1/10000, insufficient to cross the next integer
even at remainder 9999. Rust therefore divides by 10000 directly.
Route names describe control flow. OutOfRange exposes the failing index
instead of panicking. The 40-byte input is a logical prefix with irrelevant
bytes filled. Synthetic high tags probe instruction width only.

Assumes normal helper returns and the SysV preserved registers. No claim
about tree collection, lookup/removal effects, cleanup ownership, helper
semantics, later output appends, priority, whole cancel behavior or identity.
Candidate for semantic review is 0x2d32de0 within [0x2d32de0,0x2d3319b).
Zero compiler windows claimed. No gates or registries changed.

## Evidence

Change types: non-ui

Test results: Six tests in each profile. Two new tests cover 4096 decisions
(256 selector bytes, eight values and two counts) against the MUL/SHR
formula plus two outer-tag cases. The standalone verifier reads three
FDEs directly using their shared CIE, checks all local jump destinations
against decoded boundaries and compares 54 selected instructions.
It rejects four independent byte changes after digest validation.

Proof of change: Replay from repository root with Python 3.11+ and the
versions in offline.txt. The baseline exposes no per-ID routing API.

Runtime logs: [Offline disassembly and Rust output](offline.txt).
Only the independent Rust was run. No target execution or emulation.

```sh
set -e
p=research/work-items/RE-006-node115-part-orderbook-02-proof
s=src/node115-post-broadcast-targets
make doctor
make verify
python3 research/work-items/RE-001-node115-post-broadcast-targets/verify.py --target artifacts/node/115/hl-node
python3 "$p/verify.py"
for profile in '' --release; do
  cargo +1.95.0 test --locked --offline -j2 --manifest-path "$s/Cargo.toml" --target-dir work/ob02-build $profile
done
cargo +1.95.0 clippy --locked --offline -j2 --manifest-path "$s/Cargo.toml" --target-dir work/ob02-build --all-targets -- -D warnings
cargo +1.95.0 fmt --manifest-path "$s/Cargo.toml" -- --check
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

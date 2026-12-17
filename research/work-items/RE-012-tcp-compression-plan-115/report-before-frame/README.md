# RE-012 #3911 | Sender reporting before outer length admission

Transport, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base d31c5e1463b5e3a16d1983e18c33f7db701b5867.
Independent src/node115-tcp-compression-plan/src/lib.rs and tests/report.rs.

## Evidence

static.log records ELF VAs (.text offset VA minus 4096), three FDEs,
two calls and the shared R_X86_64_RELATIVE slot. In the listener poll
r13 holds input length (+0x20, also saved at +0x48). The tag and
checked prefix failure branches at 0x2b7a587 and 0x2b7a591 bypass the
normal resize join. The clamp leaves r12 as selected length. The call at
0x2b7a696 forwards r13 and r12 to 0x47855c0, which adds both and
increments operations before sampling. Only then does 0x2b7a6b8 test
the high half. RPC has the same call-before-shift order at 0x5ab5f70.
Both mutated slot displacements were rejected. See parent records for
the allocation formula and codec edges, replayed in parent.log.

Previously finish exposed only a frame or error. The new finish_reporting
callback keeps the original full width despite the inner u32 store and
reports even if the outer conversion fails. The original entry delegates
with an empty sink. This is conditional on successful allocation and resize.
Synthetic counts exercise caller arithmetic without multi-GiB allocation
or a claim that arbitrary codec results occur.

## Reproduce from root with fresh output paths

```sh
set -e
q=research/work-items/RE-012-tcp-compression-plan-115
d=$q/report-before-frame
c=src/node115-tcp-compression-plan
rustc +1.95.0 -V; python3 -V; readelf -v | head -1
python3 $d/replay.py
python3 -B $q/verify_static.py --out work/mt-report-static.json
for opt in '' --release; do
cargo +1.95.0 test --locked --offline --manifest-path $c/Cargo.toml $opt
done
cargo +1.95.0 clippy --all-targets --offline --locked --manifest-path $c/Cargo.toml -- -D warnings
cargo +1.95.0 fmt --check --manifest-path $c/Cargo.toml
python3 -B $q/qualify.py --out work/mt-report-qual2
bash $d/order-control.sh
make verify catalogue-check
```

before.log records the missing API using the new test alone on base.
initial-control.log preserves an erroneous fixture from the first run.
For n=1025 the allocation is floor(112750/100)+24=1151. Corrected tests
pass 2/2 per profile. control.log shows only the ordering test fails if
conversion is checked first. tests.log removes the checkout prefix.
Legacy probe matches 81,951 representable rows at O0 and O3, excludes
96 rows, and detects all eight mutations. That probe covers frame results
only. Refreshed the parent live source hash after replay. No dependency
changes, native execution, byte registration, masks or gate claim.
Next trace the resize failure edge and associated ownership transfer.

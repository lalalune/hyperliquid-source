# RE-002 #3929 · axum RouteFuture on Linux x86-64 node #115

Target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Only this packet changes. The question is which public source explains the
vendored coordinates and where the response path enters its header helpers.

## Observations

The inventory's eight files and build provenance's first z_vendor offset,
count and absent version agree with .rodata. Fourteen symbol-free
R_X86_64_RELATIVE addends point to those full paths from .data.rel.ro
records with matching u64 lengths and u32 line/column pairs. The verifier
checks one-based source snippets chosen from 0.6.20 at those positions.
Three are weak single braces. Scores are compatibility checks, not independent
probabilities. 0.6.19 scores 13/14 with all_the_tuples! at 232 instead of
257. 0.6.20 scores 14/14 and 0.8.4 scores 0/14. The vendor census build1
Cargo.lock checksum agrees with the 0.6.20 archive. The earlier JSON
rejection formatter alone could not discriminate 0.6.20 and 0.8.4.

The verifier reads PC-relative start and range words from the three indexed
.eh_frame FDEs, decodes each span and checks direct jump destinations
against instruction starts. The stored-response arm in 0x2b71350 jumps to
0x2b7142f after a guard leading to route.rs:167. The other arm calls
0x2e494b0 and can exit early. The common path calls through 0x64dfcc0
with rsp and r14+0x120, dispatches through [rax+0x30] into rsp+0xf0,
then passes that address and rsp through 0x64dfcc8 before testing r14+0x140.
The two slots resolve to 0x1463730 and 0x1463900. Their diagnostic references
land on route.rs:191 and :211. Both call 0x14676d0 and 0x1463d00.

## Interpretation and comparison

This supports the order Allow, body size hint, Content-Length, strip-body
decision in 0.6.20 poll. The first helper clears the supplied first word
before its null check. The second skips on a positive lookup, requires a
tag of one and equal 64-bit bounds at +8/+16, then splits zero from nonzero.
Lookup and insert names are inferred. The dynamic body method, inner poll
implementation, private handlers, full layouts and fork edits remain open.
The node Cargo.lock, features and flags cannot be recovered from this test.

Coordinator candidate for the existing node115-rust-tls-rt-vendored-crates-2b71350
window in dep-vendored-crates-01.json, runtime census record 130.
All 858 bytes outside its 15 four-byte relocation fields agree. Raw equality
is 859/918 including one coincidental zero. Computing GOTPCREL at +235/+273
from the unique relative slots for the two inferred helpers and PC32 at +812
from the unique source location raises unmasked equality to 871/918.
Each uses destination minus field VA minus four. These are target-informed
placements conditional on the inferred bindings. The census lacks symbol
names for individual relocations. Twelve fields remain unplaced, including
+805 because the panic text occurs four times. No new registered bytes,
whole-function equivalence or gates claimed.

## Evidence

Change types: non-ui

Test results: Boat Linux AMD64. Run from repository root. The first command
works without archives. Stage public MIT build inputs once for full replay.

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-axum-proof
python3 "$p/verify.py"
mkdir -p work/ax
for v in 0.6.19 0.6.20 0.8.4; do
  curl -fsSL "https://static.crates.io/crates/axum/axum-$v.crate" -o "work/ax/$v.crate"
done
python3 "$p/verify.py" work/ax > work/ax/replay
cmp "$p/offline.log" work/ax/replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: verify.py checks archive hashes before reading source,
compiles unchanged axum 0.6.20 routing/route.rs lines 186–216 with probe.rs
via rustc +1.95.0 --edition=2021 -O and runs only that local probe.
Four Allow and twelve length cases cover preservation, consumption, missing
and unequal bounds, zero and maximum. Doubles replace HTTP, Bytes and itoa.
This checks public control flow under modeled APIs. It cannot verify actual
header validation, formatting internals, ABI or native execution.

Runtime logs: offline.log records the static checks, raw relocation differences,
a mutated call displacement redirected to the other valid slot and rejected,
source mismatches and probe outputs. No captured code executed.

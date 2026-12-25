# RE-012 #3921 Info API two-minute clock and admission

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base b7ea1963d4d23c489f9770ad7a315e2ce60c8ac5. Component info-api.

## Evidence

offline.log records bytes, Capstone decode, indexed extents and both
RELATIVE bindings. ELF VAs use .text VA minus 4096 for file offsets.
In [0x2969e50,0x296a38d), the cached clock at stack +0xb8 supplies the
second and fraction at +0xbc and +0xc0. At 0x296a150 the call via
0x64e0f78 passes delta 120 and zero fractional adjustment to the full
[0x162a9a0,0x162ab02) helper. For this positive delta the branch at
0x162a9d4 subtracts one billion from leap fractions. No additional
fractional carry remains for inputs below two billion. At 0x162aa4d
division by 86400 splits the sum. Stores at 0x162aa93 return seconds,
fraction and excess whole-day seconds at offsets 0,4,8.

For valid seconds 0..86399 the only excess values are 0 and 86400.
Both pass the caller guards and produce day deltas 0 and 1 respectively.
The date call through 0x64e0aa0 at 0x296a1c8 reaches 0x16290d0
(see sibling info-api-date-carry). Zero date selects the 12 bytes at
0x4679d0 via 0x296a206. The expiry triple flows to strict comparison
at 0x296a21b. See the parent evidence for count and same-hour branches.

## Implementation and comparison

src/info-api/src/role_cache.rs now supplies checked_expiry and admit_at,
retaining the injectable admit interface. The old test-only addition
advanced dates by one and kept leap fractions. Its formula disagrees
with the operand projection on 4922/92670 synthetic clocks. Production
previously required an external callback, so that count only measures
the stub. Rust matches 185340/185340 fallback-adjusted expiries and
370680/370680 admission decisions at counts 60 and 61. The driver
encodes reuse as 255 and refresh as carried count. Cases include every
second of one day, year boundaries, leap fractions, equality, rollback
and MAX. Three temporary Rust mutants failed on 5932, 32 and 92670
records respectively. See offline.log for complete metrics.

## Reproduce

From project root on Linux x86-64 with tools in offline.log and GNU
readelf 2.42, using the existing src/info-api/Cargo.lock, run

```sh
make fde-index
d=research/work-items/RE-001-node115-role-cache-freshness
python3 "$d/info-api-date-carry/replay.py"
python3 "$d/info-api-time-carry/replay.py"
cargo test --offline --locked --manifest-path src/info-api/Cargo.toml
python3 -m unittest discover -s tests -p test_node115_role_cache_freshness.py -v
```

Date replay passed again, 173 Rust tests passed (tests.log) and all four
native evidence tests passed. Base make doctor reported analysis ready.
Signature and import checks passed. Repository-wide packet and catalogue
checks were pending at capture. Full tooling tests are centralized.
Only reconstructed Rust runs. This is static operand
projection for valid packed clocks. No arbitrary durations, malformed
clock policy, async integration, machine-code comparison, masks, new
registration or full gate claimed. Next trace the actual cache update
from refresh completion into storage and check count saturation there.

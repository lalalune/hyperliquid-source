# RE-012 #3921 Info API user-role cache date carry

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 2c805381113feb492106d1a1f7125d14f4204835. Component info-api.

## Evidence

The cache hit in FDE [0x2969e50,0x296a38d) calls through 0x64e0aa0
at 0x296a1c8 with EDI packed date and ESI day delta. RELATIVE resolves
to [0x16290d0,0x16292fc). Zero return branches to fallback. All addresses
are ELF VAs. offline.log includes FDE records, bytes and disassembly.

The helper extracts bits 4..12, adds the delta and compares against
366 minus bit 3. The fast return at 0x162929c replaces only the ordinal.
The slow path shifts the signed year by 13, reduces modulo 400 with
negative correction, and uses 365-day years plus cumulative offsets
at 0x46bcaa. Its cycle is 146097 days. At 0x1629259 the wrapping range
test accepts years -262143 through 262142. At 0x1629269 it loads new
flags at 0x46be3b and combines year, flags and ordinal.

## Implementation and comparison

Before, src/info-api/src/role_cache.rs delegated all date math and the
test stub advanced packed dates by one. CalendarTime::next_date now
implements the valid +1 case. For year boundaries the next ordinal is
one. The inferred Gregorian cycle starts at code 4 and advances by one
or two modulo seven. Constant evaluation generates the entire flag array.
The independent oracle uses both original tables, including successive
offset differences for year lengths. It checks the penultimate and last
day of every year, including zero and both extrema. Two optimized builds
each match 1,048,572/1,048,572 outputs and contain one raw 400/400 match.
Controls reject flipped leap status and rollover past MAX. No masks.

Controller data candidate [0x46be3b,0x46bfcb), dependency calendar
flags, subject to overlap review. See offline.log for probe file offsets
and hashes. No claim for offset table reconstruction, generic date
arithmetic, invalid records, machine code, panic calls, full ELF or gate.
Next connect the time helper and fallback to cache admission.

## Reproduce

Run from repo root on Linux x86-64 with versions in offline.log. Only
the independent Rust probe executes. It directly imports the module.
The crate tests use src/info-api/Cargo.lock.

```sh
make fde-index
d=research/work-items/RE-001-node115-role-cache-freshness/info-api-date-carry
python3 "$d/replay.py"
cargo test --offline --locked --manifest-path src/info-api/Cargo.toml
```

See tests.log for results. Base make doctor reported analysis ready.
Base make verify stopped on a packet digest for src/node115-agent-erase-state/nonce.rs.
make catalogue-check stopped on overlapping windows at tools/byte_progress.py:498.
Neither shared input was edited. Full tooling tests are centralized.

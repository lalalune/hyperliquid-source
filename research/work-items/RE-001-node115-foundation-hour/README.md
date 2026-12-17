# RE-001 | Calendar hour and its conversion error formatter

Foundation #3906, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

This replays the calendar-hour work from [#11149 at 7adac28593](https://github.com/lalalune/hyperliquid-source/tree/7adac285933c50483f273e3400e0e67514ae64f7/research/work-items/RE-001-node115-foundation-hour)
with the current [time module](../../../src/node115-base/src/time.rs) on
`a81792ff1ea2f415f59d0cb470462eb66edeb0fe`. Rust probes and checks are MIT.
The compiler's core library retains its MIT OR Apache-2.0 terms. All
comparisons are offline. The captured ELF supplies static data only.

## Observations

The FDE at `0x1567ad0..0x1567b94` has 28 decoded indirect calls through
`0x64e0f58` in 11 FDEs. [verify.py](verify.py) scans .text for FF 15,
resolves its signed displacement and checks instruction boundaries from
the caller's FDE start. Register-indirect calls remain outside this count.

The function loads seconds at +4, compares the unsigned word against
921,600, multiplies by 0x91a2b3c5 and shifts right by 43. A second comparison
against 90,000 admits hour 24 for an extended raw record. The [test](../../../src/node115-base/tests/time_conversions.rs)
compares both implementations for all 86,400 ordinary seconds and the
scalar conversion for all 921,600 words below the first guard, the guard
itself, its successor and u32::MAX.

The production one-line form emits the same 196 bytes and 13 relocation
fields as the [split helper](../RE-001-node115-calendar-hour-identity).
The [previous 188 and 195 byte comparisons](../RE-001-node115-foundation-calendar-parse)
remain negative. A second format site inhibits specialization of the error
helper. Adding LLVM's sink pass moves the division past the guard. All
144 bytes outside the 52 displacement bytes match. Both unwraps resolve
to base/src/time.rs line 57, columns 44 and 54. The first error has size
zero and alignment one. The second uses the eight-byte anyhow error.
Six support bodies total 326 bytes. The two source forms and compiler
settings do not establish which source or options the original build used.

## Conversion failure at 0x155c410

The first vtable at `0x63fe860` selects the Debug method through +24.
The hour driver keeps its 291 versus 293 byte failure in [records.json](records.json).
A separate [Rust probe](formatter.rs) takes the public Debug method
addresses of TryFromIntError and unit. With 16 codegen units under ThinLTO,
the compiler leaves calls at offsets 110 and 223 to the same reference
formatter. Its 21-byte FDE at `0x15eb8a0` supplies the two bytes `()` and
jumps through `0x64df720` to Formatter::pad at `0x167fa70`.
[formatter.py](formatter.py) also checks the PadAdapter table at
`0x64078f8`, its three methods and the pad body (1,809 bytes combined).

The [wave 17 candidate](../RE-002-node115-concrete-crates-wave17-census)
for this address used http::uri::InvalidUriParts, which generates the
same code shape. The [peer placement](../RE-002-i3929-vendor-peer-relocations)
left one displacement open. Its rejected trial points at `0x4645bb`.
Both that address and `0x467658` hold the 15 bytes `TryFromIntError`.
Only the latter reaches the address used by the target instruction.
The verifier replays the discarded candidate and rejects the two changed
bytes even though the text is identical.

| Complete body | Object bytes equal | Equal outside RELA fields | After placement |
| --- | ---: | ---: | ---: |
| TryFromIntError Debug | 263/293 | 261/261 | 293/293 |
| Debug for the unit reference | 13/21 | 13/13 | 21/21 |

The ten compiler relocation fields come from the two [unlinked sections](unlinked.bin).
Each signed displacement is computed from a specified destination, its
RELA addend and the field address. These destinations were selected using
node #115. [Linked equality](linked.bin) is conditional on this placement.
The 293 bytes already have a comparison and the 21-byte body is the only
new range. All are dependency bytes. The hour body, support methods and
caller sites add no first-party credit. Indirect dispatch beyond these
sites, full data and unwind identity and the Foundation identity gate remain open.

## Reproduce

The snapshot's standalone driver fails to resolve cadence, latency_ema_projection
and time_producer against the current source. The old map helper lock also
omits two current transitive dependencies. The [driver](main.rs) now uses
the actual cadence module and [build.sh](build.sh) obtains all five rlibs
from the locked base crate with ThinLTO and overflow checks. This avoids
any change to the previous map evidence. Only the hour driver adds the
sink pass. Use Linux x86-64, rustc 1.95.0, the cached dependencies and
Python with Capstone. From the repository root run

```sh
export PYTHONPATH=.:tools
p=research/work-items/RE-001-node115-foundation-hour
w=work/3906-calendar-replay
for i in one two; do
    bash "$p/build.sh" "$w/$i"
    python3 -B "$p/verify.py" "$w/$i"
done
cargo +1.95.0 test --manifest-path src/node115-base/Cargo.toml --offline --locked -j2 --target-dir work/3906-11149-review/rust-hour
python3 -B -m pytest -q --tb=short tests/test_calendar_hour_formatter_115.py tests/test_audit_i3929_vendor_peer_relocations_115.py tests/test_concrete_crates_wave17_census_115.py tests/test_collections_placements_115.py
```

[Offline output](validation.txt) includes both complete comparisons and the
retained negative. [The independent tests](../../../tests/test_calendar_hour_formatter_115.py)
relink both bodies, check caller and vtable edges and redirect every masked field.

Replaying the same locked build at `/node` and `/node-alt` changed the
Chrono crate hash and the local `driver::time::calendar_hour` symbol suffix
from the archived `f6282fbd6ff3c35f` to `835ff26d704b0994` and
`50e215bcdd16f22e`, respectively. The previous text comparison stopped at
`changed records.json` in both checkouts. Only this 16-digit Rust hash may
vary. The verifier reports both symbols and compares the remaining record
text exactly, including all body hashes, helper names and relocation fields.

Wave 17 verification on a81792ff1e stopped at the existing
`0x1468ef0..0x14691ad` placement before it could validate the archived
HTTP candidate. Its ownership scan read only inline registry rows after
sharding. The census now loads the same checked shards as the catalogue.
The fixture sets the registry schema and exercises both storage forms,
including invalid evidence hashes, IDs, bounds and targets. The prior
HTTP candidate and its rejected literal trial stay available for replay.

Loading the shards exposed nine more overlaps, starting at `0x24a57d0`.
The alternate serializer packet exports comparisons even for the bodies
its registration step skips. All nine have the same full interval and
unlinked source SHA-256 as the original Wave 17 rows. The census accepts
only these repeated bodies from that packet, checking both file pins,
the target digest, source slice and owner. Other overlaps still fail.

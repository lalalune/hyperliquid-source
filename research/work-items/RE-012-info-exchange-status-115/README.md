# RE-012 #3921 · When does exchangeStatus report a post-only interval?

Info API, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 4ddc99e94e. Static analysis and independent Rust compilation only.
Addresses are linked ELF VAs with exclusive ends.

## Evidence

The [query map](../RE-015-node115-info-api-query-map/query-map.json)
associates arm 10 with exchangeStatus. The [reader evidence](../RE-001-i11361-w20-info-request-evidence/)
left the compared fields unnamed. [census.py](census.py) checks the
vtable load at 0x297e214, its 32-byte layout at 0x64427a0 and the
indirect poll through +24. The poll at 0x2978900 calls 0x29d8a30,
which reaches 0x2a42a60. Both paths load the state pointer from
+0xb00 and call 0x2b7c760 at 0x2a42b62 and 0x2a42c80.

The reader compares two 12-byte timestamps at state +0x60 and
+0x4e04. The date word uses signed order at +0x32 in the reader,
then seconds and nanoseconds use unsigned order at +0x45 and +0x58.
Equality falls through to the absent vector sentinel. Only a strictly
earlier time constructs a one-element string vector. The template at
0x445eaa reads `time={} before post_only_until_time={}`. Both arguments
use the same formatter. Its call through the writer table at +32
inserts a space between date and time. This establishes a reason
for the message without inferring any enforcement of order restrictions.

Both branches return the first timestamp converted to milliseconds
at result +24. They divide the fractional part by a million and clamp
nonpositive totals to zero. The optional vector occupies the first
24 bytes. Format failure unwinds via +0x2b1. Failure growing the
vector unwinds via +0x285 and releases the pending string first.
Both paths destroy the vector and resume. No state write or network
operation was identified within this reader.

## Implementation and comparison

[rows.rs](rows.rs) models the observed fields with Chrono 0.4.38
NaiveDateTime and opaque intervening bytes. Names and the enclosing
state type are inferred. Two builds agree on all 37 object hashes.
[bodies.bin](bodies.bin) contains the unlinked reader. [census.json](census.json)
preserves input hashes, instructions, raw and placed bodies, FDEs,
relocations, constants, unwind data and both rejected builds.

| Function | Raw equal | RELA fields | Placed equal |
|---|---:|---:|---:|
| 0x2b7c760..0x2b7ca26 reader | 672/710 | 10 | 710/710 |
| 0x2c9f010 Vec cleanup | 116/124 | 2 | 124/124 |
| 0x3d5c9b0 timestamp display | 64/72 | 2 | 72/72 |
| 0x1628bc0 date | 503/527 | 6 | 527/527 |
| 0x162a760 time | 538/566 | 7 | 566/566 |

Only the reader is registered. Exactly one of 53 single-start FDEs
of length 710 agrees outside its ten four-byte relocation fields.
PC32, PLT32 and GOTPCREL placement uses the checked destination or slot
minus four minus the field VA. No other masks. Moving any destination
by one, flipping the first opcode or changing the reader comparisons
or clamps fails. An inclusive cutoff gives 714 bytes. DateTime with
Utc gives 710 but emits LEA at +0x158 instead of the GOT load and
a different formatter relocation.

Reader CFI and all three LSDA site records agree. The four helper
comparisons have no LSDA sites. Timestamp display has four extra
trailing zero CFI bytes. The other CFI bytes agree. The date lookup
table and numeric format constants agree. The bounds-panic source
location matches the file suffix, line 264 and column 27, with path
lengths 62 and 67. This data gap remains. Dynamic writer identity,
nested allocation, formatting and panic callees, the complete timed
caller and linked unwind identity remain open. No gate change.
Next compare the result transfer and lock cleanup at 0x2a42a60.

## Reproduce

Run from the repository root with cached locked dependencies and a
fresh pair of output directories. [build.sh](build.sh) uses the existing
jemallocator and Chrono manifests, remaps the Chrono build root to
a dot and uses rustc 1.95.0, opt-level 3, checked overflow, 16 rlib
and five ThinLTO staticlib codegen units. [offline.log](offline.log)
records versions and results.

```sh
set -eu
p=research/work-items/RE-012-info-exchange-status-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
rustfmt +1.95.0 --check --edition 2021 "$p/rows.rs"
for d in work/i34D work/i34E; do
    bash "$p/build.sh" "$d"
    (cd "$d" && sha256sum -c rows.sha256)
    python3 -B "$p/census.py" "$d"
done
diff work/i34D/rows.sha256 work/i34E/rows.sha256
```

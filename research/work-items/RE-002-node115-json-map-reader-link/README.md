# RE-002 · JSON map keys and the raw visitor

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Six complete .text FDEs match with no final masks. All addresses below are ELF
virtual addresses. Five [registered intervals](windows.json) account for
1,157 bytes. The last row adds a 25-byte formatter. The [report](linked-comparison.json)
includes compiler sections, candidate aliases, the placement witnesses and all
alternative tests.

| Start | Compiled role | Equal before | Equal after | Fields |
| --- | --- | ---: | ---: | ---: |
| 0x5c50d80 | ParserNumber::invalid_type | 91 | 100 | 3 |
| 0x5c53960 | MapAccess::has_next_key | 345 | 355 | 3 |
| 0x5c53ad0 | MapAccess::next_key_seed | 240 | 265 | 8 |
| 0x5c53be0 | deserialize_str | 319 | 352 | 11 |
| 0x5c54720 | Error::fix_position | 72 | 85 | 4 |
| 0x5c55d90 | serde_core::de::Expected::fmt for raw value | 21 | 25 | 1 |
| Total | | 1,088 | 1,182 | 30 |

## Compiled sources

Rebuild the [Wave 13 workspace](../RE-002-node115-rmp-serde-json-monomorph-census/harness/)
in a temporary directory with one package change. The [lockfile](Cargo.lock)
selects serde_json 1.0.152, SHA-256
`1741ab7a6cc54a03a89b5d563ed60075c277d9e3cfa73ad0c1f23f23974703c6`,
in place of 1.0.154. The archived Cargo workspace and sources stay unchanged.
Both versions supply the same unlinked instructions for the map and error
methods. The earlier version gives read.rs 570:9 in place of 597:9 at
the checked increments. The [release site survey](../RE-002-node115-serde-json-release-sites/)
keeps other compatible versions open. The Rust serde_json and serde_core
packages retain their existing MIT OR Apache-2.0 licensing and the
remaining sources retain the previously recorded upstream terms.

## Independent observations

* The six measured FDEs stay outside the entire witness search. One
  2,072-byte make_error matches at 0x5c53f00 outside its compiler fields.
  Its allocator, allocation-error, overflow and unwind references agree
  with the separate witnesses where shared. Of eight 775-byte
  peek_invalid_type candidates, the closest one before make_error is
  0x5c51880. It directly references the selected fix_position and calls
  ParserNumber through its sole GOT slot. It also distinguishes StrRead
  from SliceRead through the complete 619-byte [reader](../RE-002-node115-serde-json-reserve-link/)
  and identifies invalid_type from two 94-byte candidates. The latter
  directly selects one of eight custom methods which independently calls
  make_error. This selection avoids using the measured ParserNumber to
  identify its own callee. The [earlier parser](../RE-002-node115-json-raw-parser-link/)
  used fix_position as an uncredited witness.
* Two codegen units contribute the same source position. There are 45
  matching read.rs 570:9 records. A unique 12-record sequence from the
  parser places its local increment at 0x64c20d8. The separate next_key
  reference resolves outside that codegen unit. Only one other copy,
  0x64c2348, lies between the end of that sequence and the unique
  ten-record reader sequence. This uses an inferred ordering constraint.
* The parser sequence ends at 0x64c2120, where the compiler's Expected
  vtable layout agrees and the sole relocation at +24 independently
  places the 25-byte method. The compiler's formatter calls through the
  output object's vtable. Its address operand refers to the standalone
  `raw value` literal at 0x946226. The adjacent string `raw value was not
  emitted` comes from value/ser.rs line 690 in the locked release.
  Swapping those two occurrences fails. Compiler aliases that share
  unlinked instructions remain visible in the comparison.
* Signed little-endian S+A−P placement covers 18 GOTPCREL, seven PLT32
  and five PC32 fields. Moving each by eight fails all 30 comparisons.
  Substitution of the other 550 candidate addresses gives 1,476 byte
  differences. A single-bit corruption at each of 1,182 original bytes
  rejects a field or changes the output. All six shifted origins fail.
  There are no trial assignments. The helper bodies, table contents,
  exception metadata and other data receive no additional coverage.

## Offline replay

From the repository root use Rust 1.95.0, Python 3.14 with Capstone 5.0.7
and an offline Cargo cache containing the pinned archives. Keep the
original Wave 13 ThinLTO, release optimization, overflow checks,
`raw_value` and x86_64-unknown-linux-gnu target. The captured binary and
the probe executable are never run.

```sh
set -e
p=research/work-items/RE-002-node115-json-map-reader-link
out=$(mktemp -d)
CARGO_BUILD_JOBS=3 python3 -B "$p/rebuild.py" --build-dir "$out"
python3 -B "$p/rebuild.py" --objects "$out/target/x86_64-unknown-linux-gnu/release/deps"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) records comparison hashes. Agreement of
these bodies does not establish original package identity or a complete
serde_json build.

## Shared serializer check

The MessagePack and JSON census verification and disjointness checks
stopped at 0x520a2f0 after integration of the publication probe. The
probe records an independent rebuild without a registry ID. Its final
330-byte record ends at 0x520a43a. Both builds have compiler SHA-256
`201831e32a1ed85eb183b0351dbdb38f3c2935569a5863d688cd1336882d1981`
and #115 SHA-256
`af307d0d03ba0191392b992008963d98f0648d11c3aa15ddae7ad30d9d4b1047`.
The earlier check required a placement ID. The probe has none, so it
appeared to claim a second range. The census now checks the publication
report pin, both hashes, both endpoints and absence of another ID.
This leaves one incomplete registration with 309 equal bytes.

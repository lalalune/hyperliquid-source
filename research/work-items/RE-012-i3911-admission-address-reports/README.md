# RE-012 #3911 | What address reaches each admission report?

Target Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses below are ELF virtual addresses. Only independent, local
Rust runs. There is no captured binary execution, socket or live peer.

The connection limit reports the original endpoint, with its port and
IPv6 scope. The first rate excess reports the stored bucket start and
an IP address. Both carry a separate write time. Representative output
from [the offline schedule](runtime.py) follows.

```jsonl
["2024-03-01T00:00:01.002003004",["Dropping tcp stream over concurrency limit","[::ffff:192.0.2.1]:65535"]]
["2024-03-01T00:00:01.002003004",["2024-02-29T23:44:00","192.0.2.1"]]
```

## Evidence in the pinned image

The [prior connection probe](../RE-001-node115-connection-writers-2d4d2c0/)
matched the 535-byte caller. Its child was 965 bytes long against a
1,571-byte target. The [rate-bucket investigation](../RE-012-node115-rate-buckets/)
traces the decision and date conversion and leaves the logger open.
[verify_reports.py](verify_reports.py) checks both paths into the
[existing pair of line frames](../RE-008-line-framer-census-115/evidence.json).

* At 0x2afaaac the server loads the 42-byte label at 0x6061c2. The word
  store at 0x2afaac7 and the following copies place the socket at +16
  in the record passed in RDX. The call at 0x2afab0b enters 0x2d4e080.
  The unlock and stream destructor at 0x2afab14 and 0x2afab27 follow
  that call. The clock copies the record to +16 in the outer tuple.
  At 0x25f1b40 +0x14b the writer compares a word at +32 with one.
  The IPv6 path takes payload +36 and the other arm takes +34.
* The rate code at 0x59db629 skips the first-excess path when usage is
  at or below the limit. The insert call at 0x59db64a, the test at
  0x59db653 and the optional observer at +0x78 decide whether to emit.
  The bucket at +0x158 goes through slot 0x64dffe8 to 0x14c2c50.
  The next four operations copy a 17-byte IP key to stack +12.
  At 0x59db69e the assembled value reaches 0x4e3ecc0. This time the
  record starts at +12 after the outer timestamp. The row at 0x50e8d00
  emits both dates through 0x4fcd860, tests the byte at +24, and
  uses the IPv6 Display adapter or the IPv4 serializer at 0x50a2ad0.

### Three equal sections and three different destinations

The [earlier tuple census](../RE-001-node115-alt-serde-json-seq-tuples-w2/census.json)
uses a shared Display candidate with the same nine bytes in all three
positions. The name of that candidate cannot establish which method
the caller uses. Here each incoming PC-relative address field is followed
to its exact definition and then through that definition's GOT slot.
The two links must agree on all three roles.

| Address of field | Adapter | Slot | Resolved address | Rust Display type |
| --- | --- | --- | --- | --- |
| 0x25f1cdf | 0x25eb3a0 | 0x64e11c0 | 0x1688810 | SocketAddrV6 |
| 0x25f1dc1 | 0x25eb390 | 0x64e11c8 | 0x16884d0 | SocketAddrV4 |
| 0x50e8ebe | 0x50d8cf0 | 0x64e1f68 | 0x1689c10 | Ipv6Addr |

The checks include seven formatting tables and all 19 method slots.
For example, 0x6432770 reaches 0x2a916a0, whose write_fmt refers back
to a separate table at 0x644a750 with the same three entries. The table
at 0x64a0cc0 shares write_str with them and uses different write_char
and write_fmt addresses. [records.json](records.json) keeps this map
alongside the two new rows. Existing adapter provenance is preserved.

## Comparison

| Writer range, end exclusive | Source offset | Raw equal | Fixed equal | Four-byte fields | Exception sites |
| --- | ---: | ---: | ---: | ---: | ---: |
| 0x25f1b40..0x25f2163 | 0 | 1414/1571 | 1411/1411 | 40 | 6 |
| 0x50e8d00..0x50e91ae | 1571 | 1083/1198 | 1074/1074 | 31 | 8 |

[The registry](../../byte-windows/transport-admission-address-reports.json)
adds only these two first-party line bodies to foundation, following
the earlier physical writer allocation. The 2,769 bytes of
[bodies.bin](bodies.bin) are the unplaced compiler sections. Each
comparison requires a complete STT_FUNC, matching unwind extent,
CIE, call-frame instructions and exception sites. Only four-byte PC32,
PLT32 and GOTPCREL fields with zero contents and addend -4 are allowed.
The checker decodes the native field sites, checks the object symbols,
and reconstructs both the local and target placements. Each must equal
the entire corresponding function. Permitted differences in padding
of call-frame instructions and file path prefixes are inherited from
the [query comparator](../RE-008-i3926-query-writers/verify.py).

Each link checks 50 definitions or placements across 46 distinct
target functions (10,648 bytes). The additional clocks, timestamp
adapters, address formatters, reserve and cleanup paths are supporting
comparisons. Three callees are checked only at the edge in this build.
They are the file accessor at 0x14c3950 (301/354 bytes), buffer flush
at 0x1533e80 (328/346) and lower buffer cleanup at 0x2337a10 (442/482).
The producer decisions outside the measured slices, external library
bodies, filesystem timing and scheduling remain open. No whole-component
or executable identity claim.

## Implementation and independent controls

[reports.rs](reports.rs) uses ordinary Serde tuples and the existing
project writer. [build.py](build.py) builds stock and specialized
versions in a disposable offline workspace. It uses the existing
MIT [connection retention helper](../RE-012-i3911-connection-close-reports/retain.rs)
and vendored Serde implementations. The specialized copy exposes the
octet and escaping helpers, adds inline attributes to the address
paths, retains an additional I/O error destructor user for the
timestamp formatter and keeps collect_str out of line. Node compilation
uses eight codegen units and inlining thresholds of 200. ThinLTO takes
no node bytes or placement hints as input. No vendor file changes in
the checkout.

With default thresholds the rows measure 1,200 and 1,070 bytes. With
a single node codegen unit both row sections still match, but the clock
functions shrink from 535 and 522 to 526 and 513 bytes. The controls
show why the caller comparison matters. The test program and a separate
program retaining the typed functions reproduce the same complete records.

[driver.rs](driver.rs) calls the existing net-utils admission pool and
rate buckets directly. A local drop observer checks that report delivery
precedes stream destruction. Of 647 schedule operations, 13 generate
connection reports and 160 generate first-excess reports. The expected
callback stream is generated independently. It covers the global and
per-IP limits, mapped addresses, scope IDs, repeated charges, a late
first excess and a UTC day change. All inputs come from the local schedule.

The listener copies the V4 or V6 bytes and the tag of the accepted
address into its permit key at 0x2afa5ff..0x2afa691
([key path](../RE-012-i3911-ip-key-cadence/)), so 192.0.2.1 and
::ffff:192.0.2.1 have separate four-permit limits. The schedule fills
both spellings before it expects a report for either. It first expected
one shared pool, as in the folding of c7c32048cb that dec164135b
removed. With that folding put back, the driver stops at the first
mapped `hold`. The callback and report streams are the same as before.

[check.rs](check.rs) forwards the actual callbacks to the writers and
also checks 9,472 independent address rows, 639 complete or partial
write limits, actual clock values, rollover and a disabled sink. The
two deterministic files have 9,645 lines and 1,018,506 bytes in each
build. Equality checks use complete bytes. The Python tests check each
low-bit mutation, both one-byte extent changes per row, six attributes
per relocation and all cross-family adapter substitutions.

## Reproduce

Linux x86-64, rustc and Cargo 1.95.0, Python 3.12.3, Capstone 5.0.7 and
pyelftools 0.33 with the pinned binary and repository indices. Standard
output is in [offline.log](offline.log). Rust test durations can vary.

```sh
d=research/work-items/RE-012-i3911-admission-address-reports
export CARGO_NET_OFFLINE=true COLUMNS=120 LINES=36 TERM=dumb
sha256sum --quiet -c "$d/inputs.sha256"
(cd "$d" && sha256sum --quiet -c MANIFEST.sha256)
python3 -B -u "$d/build.py" --repeat --controls
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml --features tokio-permits,async-tcp --message-format=short --test consensus_rpc_admission --test rate_buckets --test ip_key_115
python3 -B tools/run_tests.py tests --only test_admission_address_reports_115.py
python3 -B tools/byte_window_overlaps.py
make catalogue-check
```

Use `--write` only when deliberately regenerating the two compiler
artifacts and their evidence digests. No project gate is changed.

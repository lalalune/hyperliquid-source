# RE-012 #11361 · Multi-user usage and volume through the HTTP writer

Info-api and fees, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference base `6c781d31682e945c15450c3c5b8e01b5e96ce7ed`.
Static observation on synthetic exchange memory.

## Reproduce

Run at repository root with Python 3.12.3, Capstone 5.0.7, Cargo and
rustc 1.95.0, cached locked dependencies and no captured execution.

```sh
d=research/work-items/RE-012-i11361-user-rate-limit-fields/dense-http
python3 -B "$d/reply.py" | diff -u "$d/reply.log" -
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Test results: 96/96 usage hashes, returned pointers and HTTP bodies match.
56 usage hits, 40 misses, four code changes detected and two default-row
sensitivity checks passed.

Proof of change: [dense-volume](../dense-volume) fixed singleton usage.
[rows-http](../rows-http) varied singleton or empty tables. Here the same
request key selects among 56 rows in each of three independently ordered
maps. Usage suffixes 32 through 87 are stored even first then odd. The
budget calls 0x2a8a600 at 0x2b919bd. With length 56 the read uses
0x2b6e540 and 0x2b41610 then probes via 0x26fe6d0. Its compares read
16+4 bytes at +72/+88 of a 96-byte entry. Hit returns entry+8, so
charged and reserved come from entry+16/+48.

A null-return hypothesis failed on the first miss. The miss path at
0x2a8a705 loads the relative slot 0x64e71a8. At 0x2a8a674 the caller's
result becomes 0x64fd9b0. Setting that initialized default's +8 word
to 321 changed suffix 90's used count from zero to 321 and left suffix
43's surplus of 18 and entire JSON unchanged. This control tests read
provenance only. It does not assert a nonzero production default.

Runtime logs: [reply.log](reply.log) gives source hashes, slot bytes,
suffix, volume, usage inputs, observed hash and return pointer, extra
usage probe groups, ready payload, path and writer lengths, HTTP status,
content type and body. Includes suffix 43's ordered path, ELF VA FDE
bounds and visited bytes, relative slots and control responses.

## Implementation and comparison

[reply.py](reply.py) reuses the checked [ready projection](../ready-volume)
with a variable request key, higher path bound and the volume hooks
removed from the expected event list. The inherited clock, allocation,
single-thread lock model and cleanup hooks remain. No lookup hooks.
Rust fold_extended and the extra venue sum feed the [wire probe](../ready-json)
using user_rate_limit.rs and info-api built offline, locked, release,
with the existing decimal helper. Rust inputs use the logical usage map.
Compare response bytes without masks, plus status 200 and JSON content type.

## Results and limitations

This joins the interpreted ready branch and arm 22 via the payload.
No claim on asynchronous scheduling, table construction, initialization,
persisted or synchronized state, relocation closure or compiled identity.
No new registry window or gate. Next trace the exchange usage writer to
test the provenance of the +16/+48 values consumed here.

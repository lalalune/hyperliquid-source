# RE-004 #3913 — packed December keys in January fee windows

Fees, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `f00aaa6bfb03b4c52d03ea4b3193ee0ce6fe956c`. Python 3.12.3,
rustc 1.95.0 (59807616e), cargo 1.95.0, checked-in lockfile. Static only.

## Reproduce

From the root with the pinned ELF and tools/x86_115.py

```sh
p=research/work-items/RE-004-i3913-per-user-fee-rate-triplets-emulation-115
d=$p/packed-year-rollover
python3 "$d/replay.py" | diff - "$d/oracle.txt"
cargo test --offline --locked --manifest-path src/node115-fees/Cargo.toml --test packed_year_rollover --test fee_rate_triplets_emulation_115
python3 "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

For before.log run only packed_year_rollover with the base version of
src/node115-fees/src/rate_selection_triplets.rs. Build cache was under work/fee/build.

## Evidence

Change types: non-ui

Test results: before.log has both failures. after.log has four passes.
oracle.txt records ELF VAs, bytes and raw flag bytes in year-residue order.
The reader call at 0x3674702 resolves through 0x64e0aa0. The interpreter follows
0x16290d0 with Jan 1 in edi and -1 in esi to return, including the byte
lookup at 0x1629270 from 0x46be3b. All 400 Dec 31 results for 2000–2399
agree with the table on the low nibble. The replay checks both unwind ranges.

Proof of change: 58/400 entries use 7 for the previous Dec 31 weekday
Monday. Rust previously encoded zero. The difference changes BTreeMap
membership after subtraction across New Year. With January 1 2020 as
0xfc8011, the helper returns 0xfc76df. Inserting a corrupt 0xfc76d8
alongside it detects accidental selection of the old key.

Runtime logs: before.log, after.log, oracle.txt and parent-replay.log.

## Results and limitations

The independent Rust calculation shifts the modulo origin by one day.
The parent packet's historical Python pack_date model still uses zero
for Monday and is unsuitable as an oracle for these years. Its fixtures
are preserved. No native execution, masked comparison, compiled window,
full gate or reporter identity claimed. Next check the aggregate readers
and their caller across this boundary.

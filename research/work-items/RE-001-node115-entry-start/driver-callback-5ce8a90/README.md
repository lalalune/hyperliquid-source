# RE-001 #3929 · What survives a failure in driver field +152?

Foundation / node-runtime, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 18965470e36be4f332702d590d5b30cbb68085f4.

## Reproduce at repository root

```sh
d=research/work-items/RE-001-node115-entry-start/driver-callback-5ce8a90
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 "$d/replay.py" >work/callback.log && cmp work/callback.log "$d/offline.txt"
```

Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, GNU readelf 2.42,
rustc 1.95.0. Two rustc --edition=2021 --crate-type=cdylib -O --emit=obj
callback.rs builds plus rustc --edition=2021 --test callback.rs.
Only synthetic tests execute. No Cargo dependencies.

## Evidence

driver-owner-5ce8b70 previously left this call opaque. Its replay binds
ELF VAs 0x5ce8bb5 and 0x5ce8d01 via RELATIVE 0x64ecb90 to
[0x5ce8a90,0x5ce8b64). At +16 of this 24-byte owner a null pointer
skips the nested operation. Otherwise the compare-exchange loop on
inner+48 retries from the returned word. Mask 4 suppresses the update.
Success sets mask 2 and old mask 1 selects table +16 with data at
inner+40, even if mask 2 was already set.

A callback exception at 0x5ce8ada enters 0x5ce8b21. Both paths release
the nested reference via the original slot on the final decrement.
RELATIVE 0x64e17e8 selects [0x5ce84d0,0x5ce8551) among identical bodies.
This routine snapshots the state once. Masks 1 then 8 select table +24
with data at +40 then +24 respectively. Both calls share landing
0x5ce8529, so failure of the first skips the second. Inner then outer
weak counts still guard 64 and 24 byte releases. A second failure during
outer unwind reaches panic_in_cleanup at the call site 0x5ce8b36.

## Comparison and limits

offline.txt includes the identical build digest, FDEs, disassembly,
placement records and both byte streams. notify matches 194/212 raw,
212/212 placed. dispose matches 120/129 raw, 129/129 placed. Nine
PLT32/GOTPCREL fields resolved, zero masks. LSDA 32/32 and 12/12.
Flipping one bit per byte breaks equality across both bodies and tables.
256 nested cases exercise all low nibbles, four failure selections
and absent, final, shared weak or shared strong ownership. The mock
records release sizes without freeing memory. No double panic executed.

The Rust names and ordering choices model these instructions. Assume
valid live slots, tables, nonzero owned counts and exclusive disposal.
No claim of unique source atomics, callback ABI beyond these registers,
concurrent interleavings or concrete table identity. The prior tokio-driver
and w4-thinlto-rust-alloc windows already cover both ranges. No new
registration or gate requested. Next trace where the callback tables
are installed. make verify passed on base. make catalogue-check still
reports stale research/catalogue/byte-coverage.json.

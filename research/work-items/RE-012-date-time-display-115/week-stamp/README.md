# RE-001 #3906 Foundation calendar weeks on both timestamp passes

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
base 76ecc89d1e5411303d3250a216eeee05c8a1e546. Independent MIT Rust.

## Evidence

Change types: non-ui

Proof of change: iso_stamp lacked both non-ISO fields. For 1970 Thursday
with Sunday week zero alone the previous path lacked a date constructor.
week_stamp.rs now yields Jan 1. Weeks::date runs after split-year validation,
preferring month/day or ordinal, then Sunday, Monday and ISO in that order.
Both week constraints are rechecked even when the epoch supplied the date.

Runtime logs: [offline.log](offline.log) gives static ELF VAs, bytes, FDEs,
toolchain, source hashes, RELATIVE rows and negative controls. Text file
offset is VA minus 4096. At 0x16278b8 and 0x16278cd the +72 and +80 tags
and weekday !=7 lead to calls 0x162795e and 0x162799e with ECX 6 and 0.
0x1627320..0x162742e rejects week >=54 or unrepresentable year with
RAX=1 (range). It reads Jan 1 flags at 0x46be3b, adjusts two weekday
differences and rejects ordinal <=0, >366 or packed mask >=0x16e1
with 0x101 (conflict). Success carries the packed date above bit 31.
0x16279c9 and 0x16279df and 0x16279f2 recheck civil, ISO and ordinal/week fields.
0x1627be0..0x1627c66 divides ordinal plus six minus the weekday relative
to the requested start by seven. This explains why week zero can succeed.

## Reproduce

Use the prior locked offline Chrono 0.4.38 tree to isolate shared lock
drift. From repo root use the commands below. Only local builds execute.

```bash
b=work/week-replay
git worktree add --detach "$b" 032dcdc728070efc9ea050cee973f3eaa17ff1e7
mkdir -p "$b/work"
p=research/work-items/RE-012-date-time-display-115
s=src/node115-date-time-display/src
cp -r "$p"/{ordinal-stamp,civil-stamp,split-stamp,iso-stamp,week-stamp} "$b/$p/"
cp "$s"/{ordinal_stamp,civil_stamp,split_stamp,iso_stamp,week_stamp}.rs "$b/$s/"
(cd "$b" && python3 "$p/week-stamp/replay.py") | diff - "$p/week-stamp/offline.log"
```

Test results: 2290400/2290400 Chrono comparisons including missing fields,
invalid input, year limits and epoch retry. 320656/320656 direct probes
using target flags across a Gregorian cycle and extrema passed. Corrupt
body hashes rejected. rustc 1.95.0 edition 2024 -O -C overflow-checks=yes
produced identical objects twice. make doctor and make verify passed,
make catalogue-check reported stale README.md before edits.
No byte claim, normalization or gate. Existing dependency comparison
node115-ovf-vendor-1627320 already covers this helper. Next connect
the record layout at 0x1627e60 to the logical converter.

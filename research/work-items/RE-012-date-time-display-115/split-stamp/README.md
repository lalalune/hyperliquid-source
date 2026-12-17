# RE-001 #3906 Foundation split calendar year

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on 23d31efc83afe379fb994a76e47fd59ca58dde04.

## Evidence

Change types: non-ui

Proof of change: Civil previously required a full year. Independent MIT
src/node115-date-time-display/src/split_stamp.rs accepts quotient and
remainder constraints on both passes through parsed_stamp::convert.
For example suffix 69 selects 2069 without a century but permits 1969
when the epoch supplies that year on retry.

Runtime logs: [offline.log](offline.log) records unmapped raw bytes by ELF VA
(text file offset VA minus 4096), readelf FDEs, xrefs and hashes.
The calls at 0x1627e7c and 0x1628377 resolve to 0x1627430..0x1627af5.
At +16/+24/+32 the tag/value pairs select full, century and suffix.
0x162746c checks suffix unsigned before testing negative century, then
two jo branches check product and sum. Century alone reaches 0x1627674.
0x16274a9 checks suffix before rejecting a negative constrained year,
then checks quotient and remainder. 0x162753d selects 1900 for suffix
>=70 and 2000 otherwise. The error merge at 0x1627a34 retains byte
one (0 range, 1 conflict, 2 missing). No masking. Existing catalogue
node115-ovf-vendor-1627430 reports 1685/1685 equal non-relocation
bytes for the Chrono dependency. This supports the offline oracle.

## Reproduce

Test results: make doctor, make verify and make catalogue-check passed
at the working revision. Current cargo build --manifest-path
src/node115-base/Cargo.toml --offline --locked --release -p chrono
failed because the shared lock needs updating. Use a fresh detached
worktree for the locked oracle, preserving the shared graph.

```bash
b=work/split-replay
git worktree add --detach "$b" 032dcdc728070efc9ea050cee973f3eaa17ff1e7
mkdir -p "$b/work"
p=research/work-items/RE-012-date-time-display-115
s=src/node115-date-time-display/src
cp -r "$p"/{ordinal-stamp,civil-stamp,split-stamp} "$b/$p/"
cp "$s"/{ordinal_stamp,civil_stamp,split_stamp}.rs "$b/$s/"
(cd "$b" && python3 "$p/split-stamp/replay.py") | diff - "$p/split-stamp/offline.log"
```

Rustc 1.95.0 edition 2024 -O -C overflow-checks=yes produced identical
objects twice. 807100/807100 results agreed with offline Chrono 0.4.38
including signed extremes, incomplete inputs, conflicting parts, offsets
and leap days. Altered body and table digests rejected. Only local Rust
ran. No new compiled match, registration, ABI or gate claim. Next resolve
ISO week constraints and construction across calendar year boundaries.

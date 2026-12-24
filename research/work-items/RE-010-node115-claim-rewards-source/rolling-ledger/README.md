# RE-010 #3924 claimRewards rolling ledger destinations

Action-dispatch, Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base fa19c3d962c148b45acc2e96d7329d8960a1413a exposed decisions only.
Independent MIT ImmediateWriter::write_rolling in
src/node115-claim-rewards/writer.rs now selects a name and backend,
encodes a ledger line using event time and submits using recorder time.

## Reproduce

Linux x86-64 root, Python 3.12.3, Capstone 5.0.7, GNU binutils 2.42,
rustc 1.95.0. Offline, only independent code runs. tests.log strips
checkout prefixes and trailing whitespace.

~~~sh
set -eo pipefail
p=research/work-items/RE-010-node115-claim-rewards-source
s=src/node115-claim-rewards
for mode in '' --release; do cargo test --offline --locked --manifest-path $s/Cargo.toml $mode; done
python3 -B $p/verify.py | diff $p/verification.json -
for x in immediate-writer writer-rotation rolling-ledger; do
  python3 -B $p/$x/replay.py | diff $p/$x/static.log -
done
sha256sum -c $p/MANIFEST.sha256
~~~

## Evidence

ELF VAs in static.log, including writer-rotation replay. Daily at
0x1546699 loads descriptor 0x43aa84, hourly at 0x1546606 loads
0x43ab07. Each 0xc0 consumes an argument. Length-prefixed literal
segments include the slash even if the prefix ends with one.
Both calls resolve to 0x141e3a0. The prefix adapter at 0x15ebba0
passes pointer and length through slot 0x64df720. Date formatter
[0x150ce90,0x150cf4d) supplies six bytes %Y%m%d at 0x465bc9.
[0x150cf50,0x150cfdb) uses digit pairs at 0x46ea12 and omits
the leading zero below ten. The hour is an integer without padding.
0x4e3c663 passes the resulting string to 0x14c3b30 before replacing
the old backend. Names describe inputs to that call only.

## Results and limitations

24 tests per profile. Two builds each match 19006/19006 submitted
names across 731 days, daily and hours 0..24, against decoded target
templates, decimal bytes and the ledger-date ordinal table. Changing
the hourly literal breaks 18275 names and changing the leap day
correction breaks 26. The integration test checks repeated writes,
different event and recorder dates, line framing and post callback.
Only enabled slots and ordinary four-digit years validated. Disabled
slots omit temporary name construction. No filesystem effects, full
format engine, backend internals, unwind or executable identity
claim. No normalization, gate or registration requested. Next trace
whether 0x14c3b30 transforms the supplied name before opening.

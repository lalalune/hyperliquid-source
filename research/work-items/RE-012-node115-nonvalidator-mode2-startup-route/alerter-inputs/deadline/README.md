# RE-012 #3927 — When does the active match reach social verification?

Node-runtime, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 390810aee821e9ce4e11e77479e7afa74942c833. The earlier test checkout
79cef1d1cdb8281e30d7a94dbbc9d326603de4d6 has the same node-runtime tree.
Review 7adac285933c50483f273e3400e0e67514ae64f7 supplied a lead only.

## Evidence

ELF VAs in static.log. In the 0x5a35f50 unwind range the full vector
match at 0x5a37cb3 leads to a low-bit test. This reconstruction starts
only on the zero-bit path to 0x5a38235. It saves the byte at rsp+0x18c
and reads three words at rsp+0x180. EDX gets 0x3f480 (259200), ECX zero.
RELATIVE slots 0x64e0f78 and 0x64e0aa0 resolve to Chrono time addition
and date add_days respectively (see RE-002-node115-vendor-overflow-census
at 0x162a9a0 and 0x16290d0). A zero date result at 0x5a382f5 selects
0x4679d0, whose little-endian words are 0x7fffd6de, 86399, 999999999.
These match vendored chrono 0.4.38 NaiveDate::MAX (year 262142,
ordinal 365, flags 14) and NaiveTime::MAX.

I infer a deadline from the saved timestamp plus three days. At
0x5a38972 signed date comparison takes precedence over unsigned
seconds at 0x5a38981 and unsigned nanoseconds at 0x5a38990.
Earlier inputs reach 0x5a38999 (format at 0x4482b4). JAE at 0x5a38997
includes equality. It reaches the saved byte test at 0x5a389f1.
Zero selects the social verification error at 0x5a38b3a (0x433ce4).
Nonzero clears EBP and takes the success path.

## Reproduce

From the repository root after make verify index fde-index, GNU binutils
2.42. The worker verification log confirmed the node signature.
Only the displayed instruction and data spans were exported. Symbol
annotations are stripped and no operands or bytes masked.

```bash
elf=artifacts/node/115/hl-node
sha256sum "$elf"
objdump --version | head -1
grep -E '^0x(5a35f50|16290d0|162a9a0)' work/index/node-115-fde.tsv
readelf -rW "$elf" | grep -E '^0*(64e0aa0|64e0f78) '
for range in 5a37c9d:5a37cb9 5a381d7:5a381e5 5a38235:5a3832a 5a3894b:5a38a04 5a38b3a:5a38b65; do
  objdump -d -Mintel -w --start-address=0x${range%:*} --stop-address=0x${range#*:} "$elf" | cut -d'<' -f1 | sed 's/ *$//'
done
for range in 4679d0:4679dc 4482b4:4482cd 433ce4:433d0c; do
  objdump -s --start-address=0x${range%:*} --stop-address=0x${range#*:} "$elf" | sed 's/ *$//'
done
```

Rust 1.97.1, Cargo 1.97.1 via installed stable (default rustup 1.95.0
sync failed with permission denied). Existing node-runtime lockfile.

```bash
cargo +stable test --locked --offline --manifest-path src/node-runtime/Cargo.toml --target-dir work/lock7/target --test time_lock_deadline
```

Run with only the new test added to base for before.log (missing module,
exit 101), then include src/node-runtime/src/time_lock.rs for after.log
(two pass). In a scratch copy change only `now < deadline` to
`now <= deadline` for control.log (both fail, exit 101). Restore and
append `--test time_lock_request` for recheck.log (four pass on base
plus changes). Logs retain the error or test runner output, excluding
build chatter and unrelated warnings. Thread IDs and timing vary.

The test imports the independent Rust module by path because main has
no monitor or library module declaration. No production wiring, clock
acquisition, bypass semantics, hash validation, diagnostic formatting
or whole-function equivalence is claimed. Next connect this decision
when the active-record consumer lands. No target or PR code executed.

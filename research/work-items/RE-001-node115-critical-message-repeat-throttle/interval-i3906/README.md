# RE-001 #3906 | Critical-message repeat deadlines

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Rechecked both tests on b0a2fe9b2eb72bd4bebfe97c2597c0d8ed013dc9.
Tested base b0b537615ecffe9a387219994ac2f7977d53b7d4. Review lead
7adac285933c50483f273e3400e0e67514ae64f7 covers hourly counts at
0x1545390, a different path. No review code executed or reused.

## Static observations

See static.log (linked ELF VAs, selected instructions, no masks), the
parent handler export and RE-012-node115-utc-cadence-order. The two
binary64 periods 300 and 1 at 0x1509d18 and 0x1509d2f have independent
zero date words. Both calls pass r15 through slot 0x64e0008 to 0x154ce40.
A zero date skips to the update. Otherwise the deadline must be strictly
earlier than the sample, down to the unsigned fraction at 0x154cfb2.
Equality returns zero without storing. The first success jumps over
the second call and count reset. Only second success exchanges the count
for zero. At 0x150a083 increment followed by cmovne retains MAX on wrap.

## Interpretation and limits

The Rust state combines the existing seconds-based UTC gate with the
parent packet's branch observations. Two identical initial samples can
both proceed because the first leaves the short timer uninitialized.
After the short gate opens at 300 seconds, a pending repeat survives
long success at 301 seconds. Another sample exactly then is suppressed,
so one nanosecond later the short gate drains two. Clearing on long
success instead drains one (control.log).

Only the dedicated test imports this module by path. Crate export and
caller integration remain open. Next bind the key lookup to that caller.
No reporting, output ABI, target execution, byte equivalence or gate claim.

## Offline reproduction

Run from repository root after make index fde-index. Installed stable
Rust/Cargo 1.97.1 used because pinned 1.95.0 was unavailable. For
before.log apply only the integration test on base (missing module, exit
101). For control.log insert `self.pending = 0;` immediately inside
`if self.long.tick(now)` (exit 101). For after.log use the unchanged
candidate (exit 0). Each run uses the same cargo command. Logs retain
output from the first error (before) or running line (control and after),
omitting unrelated dependency warnings.

```sh
elf=artifacts/node/115/hl-node
sha256sum "$elf"
objdump --version | head -1
readelf -rW "$elf" | grep 64e0008
grep -E '^0x(1509b70|154ce40)' work/index/node-115-fde.tsv
objdump -d -Mintel -w --start-address=0x1509d18 --stop-address=0x1509dbe "$elf"
objdump -d -Mintel -w --start-address=0x150a083 --stop-address=0x150a0a7 "$elf"
objdump -d -Mintel -w --start-address=0x154ce40 --stop-address=0x154cfe0 "$elf" | grep -E '^ 154(ce5[479]|cf(9b|9e|a1|a3|a7|a9|ac|ae|b.|c.)):'
cargo +stable test --offline --locked --manifest-path src/node115-base/Cargo.toml --target-dir work/w8-3906/target --test crit_msg_repeat --quiet
```

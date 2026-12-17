# RE-001 #3906 · Foundation hourly writer replacement

Linux x86-64 node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Does failure before releasing the previous writer leave the same stream installed
as failure during release?

## Static observations

[Target excerpts](target.txt) use ELF virtual addresses and unmodified instruction bytes.
In the FDE at 0x476f710, 0x476f780 calls rotation through slot 0x64e0f80.
The replacement branch sets r15 to the writer at +0x48. At 0x476f7f5 the
[preparation routine](../../RE-001-node115-foundation-record-writer/README.md)
receives stack storage for its result. The call at 0x476f7fe passes the old
writer to 0x4770570, which calls the [lazy opener](../../RE-001-node115-foundation-liner/README.md)
and flush helper.

At 0x34de9c, the LSDA header ff ff 01 11 selects a 17-byte ULEB128
call-site table relative to 0x476f710. The first entry covers offsets
[0, 0xeb) with no landing pad. The next entry eb 01 08 d1 03 00 covers
[0xeb, 0xf3) with cleanup at +0x1d1 (0x476f8e1). Thus only the release
call of this pair enters that cleanup. Five 16-byte stores install the
prepared writer, then 0x476f914 resumes unwinding. Normal return also
copies 80 bytes but continues to date and hour stores at +0x98/+0xa8/+0xa9,
then calls 0x4774800 before publishing time at +0xa4/+0x9c.

## Inference and controls

The old date, hour and timestamp should survive either failure. A forced
flush should reveal the original path after failed preparation and the new
path after failed release. The test rotates backwards across midnight.
A file blocking the new parent triggers EEXIST. A directory blocking the
old lazy append triggers EISDIR. After removing each obstruction the test
checks both paths before and after flush, including absence of rejected bytes.

Main already implements this ordering. Review `7adac285933c50483f273e3400e0e67514ae64f7`
covers daily release failure but lacks the paired hourly preparation control.
Inspected via `git show origin/review-11149:src/node115-base/tests/daily_liner.rs`
and the corresponding src/daily_liner.rs. Only main's tests were extended.

## Reproduction

From repository root with GNU binutils 2.42 after `make index fde-index`,
run the following block, trimming trailing spaces for target.txt.
Only selected ranges are shown. The sed filter removes symbolic labels.

```bash
b=artifacts/node/115/hl-node
sha256sum "$b"
grep -E '^0x(476f710|4770570|1546570|14c3b30|14c3950|15020f0)\b' work/index/node-115-fde.tsv
readelf -rW "$b" | grep -E '64e(0020|0028|0f80) '
objdump -s -j .gcc_except_table --start-address=0x34de9c --stop-address=0x34deb4 "$b"
for pair in 476f780:476f78c 476f7b7:476f7d9 476f7ed:476f848 476f875:476f88e 476f8e1:476f919 4770570:4770589 14c3b51:14c3b5c 14c3be8:14c3bf0; do
    objdump -d -Mintel --start-address=0x${pair%:*} --stop-address=0x${pair#*:} "$b" |
        sed -nE '/^ [0-9a-f]+:/ {s/ <.*//;p;}'
done
```

[Offline output](tests.txt) retains harness output from the first running
line onward. Before at `cd9628b8f62e20019b5b5969c2f11e33c5a5b672` passed 5/5.
After at `1d0fad175b166ce73dc2ba7ffa9a5a0f23fe8720` plus this test passed
6/6. No intervening changes under src/node115-base. The isolated run shows
both expected caught panics. Test file SHA-256 after the change is
`53919a49b0a8adc6f5223e35041287d3ca09a96ca168ec71a2358bb05461f6f4`.

```bash
cargo +stable test --locked --offline --manifest-path src/node115-base/Cargo.toml --test daily_liner
cargo +stable test --locked --offline --manifest-path src/node115-base/Cargo.toml --test daily_liner hourly_rotation_unwinds -- --nocapture
rustfmt +stable --edition 2024 --check src/node115-base/tests/daily_liner.rs
```

Pinned 1.95.0 was absent and rustup could not create its update temporary
file. Used installed rustc 1.97.1 (8bab26f4f) and Cargo 1.97.1 (c980f4866)
with the unchanged lockfile. No target execution, compiled comparison,
normalization or progress credit. Catching the unwind probes reconstructed
state only. Whether an enclosing target caller recovers remains open.

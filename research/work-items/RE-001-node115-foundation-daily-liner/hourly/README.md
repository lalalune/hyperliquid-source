# RE-001 #3906 · Switching a DailyLiner to hourly files

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The input tree is `b0f91c7249676d9fdd2e12c415c200125069ba4c` plus the
accompanying Rust change. Addresses are linked ELF virtual addresses.
Only [0x1546000, 0x1546373) receives new comparison credit.

## What survives a failed removal?

The call at 0x1545dde follows the [daily constructor](../open/README.md)
and reaches this FDE through slot 0x64e0fa0. The switch reads UTC once.
Both filenames use the newly sampled date, even across midnight.
The old writer at +72 is dropped only if present. A release failure at
0x154619a reaches 0x15462c2 and installs the prepared 80 bytes before
cleanup. A preparation failure reaches 0x15462fd and leaves the old
writer in place for cleanup. The input here is consumed. The earlier
[rotation evidence](../hourly-unwind/README.md) describes a different
caller that borrows the stream.

The daily path is checked at 0x15461e3 after writer replacement.
A failed metadata lookup drops its I/O error. A successful lookup
must yield zero at the 64-bit size field to reach 0x1546243.
The helper at 0x1502b80 rechecks the path. The move at 0x1502bae
preserves this first helper result in ebp. At 0x1502cfb the success
arm stores bpl at +1, then zero at +0. This rules out the old
unit result. The following outcomes use synthetic filesystem responses.

| Helper observations | Return fields | Caller |
|---|---|---|
| Absent on entry | 0, false | Continue |
| Present and removal succeeds | 0, true | Continue |
| Removal fails and the path disappears | 0, true | Continue |
| Removal fails and the path remains | 1, error pointer at +8 | Unwrap fails |

The caller ignores the success payload. It checks tag 1 at 0x1546249.
The Rust [helper](../../../../src/node115-base/src/daily_liner.rs)
now preserves the initial presence flag. Its test checks a missing
path, a directory and successful removal at lengths 383 and 384.
At 0x1502bb8 the short branch includes 383. It appends a zero and
uses the imported unlink at 0x1502c0e. At 384 the call at 0x1502d27
passes the original slice and 0x5cad750 to 0x5c78ed0.

## Byte and cleanup checks

Two compiler runs over separate Cargo target directories produce the
same [unlinked section](body.bin) and [records](records.json).
The 883-byte STT_FUNC agrees at 778 positions before masking.
All 771 bytes outside 28 four-byte displacements match. Each field
has addend -4 and kind PC32, PLT32 or GOTPCREL. The verifier checks
the compiler role and the destination decoded from the target. It
checks the three format strings, the 32-byte error vtable with two
RELATIVE methods, and the unwrap Location. The source remap and
the position of the unwrap in [driver.rs](driver.rs) deliberately
reproduce `base/src/daily_liner.rs` line 58 column 51.
The 64-byte exception table at 0x1795a0 agrees with the object,
including all nine call-site regions. The verifier rejects one
bit flip at each of 883 positions, including redirected operands.

The prior [941- and 1,156-byte attempts](../README.md) remain recorded.
Two more controls keep all other probe settings fixed. Replacing the
boolean return with unit yields 868 bytes. Using the previous
`is_ok_and` predicate yields 915. The successful `map_or_else`
form reproduces the metadata error path. The selector and UTC adapter
remain external calls for this comparison.

## The removal helper and its seven open references

The [file utilities packet](../../RE-009-node115-file-utils/README.md)
already registered 0x1502b80..0x1502d92. Its compiler result binds 20
of 27 fields. The independent [probe](build.sh) compiles the private
Rust helper across a crate boundary. It reproduces the registered 530
unlinked bytes, SHA-256
`7c118a995631a40fb4349f75b854174d1119d30d9a3a3e24b26b4816e3b22681`.
429 agree directly and all 422 outside the references agree. The
48-byte table at 0x175ce0 agrees across all six exception regions.
This adds no window. [unlink_check.py](unlink_check.py) checks all 27
fields against the original table, plus the following object material.

| Offsets | Symbol base in #115 | Check |
|---|---|---|
| 123 | 0x64c2fb8 | The static I/O error descriptor points to 42 bytes at 0x948f33 for an unexpected NUL. |
| 197, 442, 464 | 0x64f01c0 | The same 32-byte LazyLock has state 3 at +24. Two PC32 addends of +20 resolve to the state, while -4 resolves to the cell. |
| 408 | 0x5cad750 | The 40-byte long-path unlink callback uses the unlink and errno imports. |
| 471 | 0x63fe250 | The Once table at +24 and +32 points to 0x1568980 and 0x155fd80. Both 78-byte bodies and their three references agree outside displacement fields. |
| 478 | 0x63fe278 | The Location points to the 76-byte rustc source path ending in std/src/sync/once.rs, line 219 column 20. |

The cache stores 0x1568de0 as its initializer. The address and cell
layout are established. The initializer in this build measures 2,448
bytes against 2,364. The mismatch remains in the records.

On a persistent removal failure, 0x1502c91 selects the diagnostic
template at 0x44a8b1. The code at 0x1502cac selects the 120-byte
[bounded formatter](../../RE-001-node115-foundation-bucket-timestamp/README.md)
at 0x14ce760. It starts with 10,000 bytes and emits the marker at
0x464cab on exhaustion. Rust now wraps the diagnostic in LimitedDisplay
before constructing the error. The caller and diagnostic formatter
match outside their references. No new credit is claimed for the
formatter, error constructor, initializer, writer drops or callbacks.

The compile probe takes the address of the I/O error drop function
in the removal crate and passes it through black_box. The control
using the earlier direct error construction and no address reference
measures 446 bytes. With bounded formatting alone it measures 533.
Declaring the address provider but omitting its use produces 530 bytes
with fixed mismatches at 358, 370 and 507. Those three argument
instructions load the error value where #115 takes its address.
The three alternatives are retained with their relocations.

[Static interpretation](trace_switch.py) follows both target FDEs,
including the call into 0x1502b80. The 35 cases take 4,958 instruction
steps at 288 distinct addresses. The clock, calendar conversion,
formatter, allocation and drop effects, metadata, path conversion,
long-path helper, error construction, Once and system calls use
fixture responses. The exception cases transfer control to the
recorded landing pads on simulated faults. They do not execute an
unwinder, a captured program or the compiler probe. Other callers,
long-path internals, the complete shared call graph, linked placement
and the component denominator remain open.

## Build inputs

The same two builds on the preceding base `de67d536c754ec8749d5505c0f23941589a69173`
produced identical bytes, field locations, targets and trace results.
After posix_recurrence.rs changed, ten symbol strings in the removal
evidence acquired different ThinLTO suffixes or anonymous names.
The [recorded exports](records.json) are the raw result on the input
revision at the top of this packet. No name normalization is applied.
Use the accompanying changes on that base to compare complete exports.
The static replay runs without recompilation.

## Offline replay

Linux x86-64, Python 3.14.10, rustc and Cargo 1.95.0. Cache the locked
node115-base and registration-retry dependencies. Bash uses ThinLTO,
16 probe codegen units, release optimization and checked arithmetic.
The existing registration crate provides the process allocator.

```bash
set -e
p=research/work-items/RE-001-node115-foundation-daily-liner/hourly
d=work/3906-hourly-replay
for b in a b; do
    bash "$p/build.sh" "$d/$b" "$d/$b/obj" fresh
done
for c in unit predicate direct unaddressed local; do
    bash "$p/build.sh" "$d/a" "$d/$c" "$c"
done
python3 -B "$p/verify.py" --builds "$d/a/obj" "$d/b/obj" "$d/unit" "$d/predicate" \
    "$d/direct" "$d/unaddressed" "$d/local" > "$d/rebuilt.log"
cmp "$p/offline.log" "$d/rebuilt.log"
python3 -B "$p/verify.py" > "$d/replay.log"
cmp "$p/offline.log" "$d/replay.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest discover -v -s tests -p 'test_foundation_daily_*_115.py'
CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true CARGO_TARGET_DIR="$PWD/$d/tests" \
    cargo +1.95.0 test --release --offline --locked --manifest-path src/node115-base/Cargo.toml \
    --lib --test daily_liner --test liner_rotation --test record_writer --test collector_producer
```

Add `--write` to the seven-build invocation to regenerate the
records and section. The [offline log](offline.log) includes the
rejected variants. The earlier JSON framing manifest pins the entire
daily_liner.rs file. Its framing implementation is unchanged.

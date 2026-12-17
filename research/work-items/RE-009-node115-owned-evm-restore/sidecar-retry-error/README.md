# RE-009 storage · Exhausted EVM restore sidecar copy

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Test baseline `f4bfcbe6f1bcfef3e8338bc9fd9e690b58962cbd`.
The [parent study](../README.md) identified the copy loop and delays.
This follow-up recovers the error returned when all four attempts fail.

## Evidence

[target.txt](target.txt) gives selected ELF virtual addresses, instruction
bytes, relocation targets and data. At 0x446860a the restore caller invokes
0x1505de0 through 0x64e0a58 and branches on error at 0x4468613. At
0x1505ec3..0x1505ee6 the operation is the nine bytes at 0x465a30
(`copy_file`) and the delay slice is three little-endian doubles at
0x465a18 (1, 5, 30). Both attempt sites 0x15612e1 and 0x1561411 use
0x64e11f8, the catalogued std filesystem copy at 0x5c9bd10.

A successful retry jumps to 0x15614c7. On failure 0x1561424 converts the
new error, 0x1561432 drops the previous one and 0x1561438 replaces [rsp].
After the last delay, 0x156144a builds three arguments from the saved
operation, original slice and [rsp]. The template at 0x44b859 has literal
lengths 20, 17 and 10 separated by 0xc0 argument slots. The third callback
through 0x64dfc28 reaches anyhow Display at 0x1457050 → 0x1456ae0.

The slice callback 0x15eae30 emits brackets, stepping eight bytes per item.
0x167e150 inserts comma-space and dispatches via 0x63fe758 + 0x18.
The normal element path at 0x15ea310 emits `Duration(`, loads a double
and calls decimal shortest 0x167c040 with a minimum of one fractional
digit before writing `)`. This supports the spelling in the regression
for these three whole seconds. The OS suffix comes from host error Display.

## Reproduce

Run from the repository root after `make index fde-index`. GNU binutils
2.42, selected ranges only, with symbol annotations removed and no byte masks.

```bash
b=artifacts/node/115/hl-node
sha256sum "$b"
objdump --version | head -1
grep -E '^0x(44681e0|1505de0|15612a0|15eae30|15ea310|1457050)\b' work/index/node-115-fde.tsv
readelf -rW "$b" | grep -E '000000000(64e0a58|64e11f8|64dfc28|64dfa40|63fe770|64e11e8) '
for r in 4468601:4468619 1505ec3:1505ef7 15612b1:15612ed 1561313:156133a 15613fd:15614da 15ebba0:15ebbb3 15eae4f:15eae5e 15eae70:15eaeaa 15eaebe:15eaecd 167e187:167e18e 167e1b1:167e1ba 15ea32f:15ea340 15ea35b:15ea36c 15ea374:15ea37a 15ea3c3:15ea3db 15ea52d:15ea53c 1457050:1457058; do
    objdump -dw -Mintel --start-address=0x${r%:*} --stop-address=0x${r#*:} "$b" |
        sed -nE '/^ [[:xdigit:]]+:/ {s/ <.*//;p;}'
done
for r in 44f3c9:44f3db 465a18:465a39 44b859:44b88f 46eadc:46eadd 46e7bb:46e7bd 458ea8:458eb0 46e7c4:46e7c5 46e84d:46e84f; do
    objdump -s --start-address=0x${r%:*} --stop-address=0x${r#*:} "$b" | tail -n +5 | sed "s/ *$//"
done
```

Linux x86-64, rustc 1.97.1 (8bab26f4f), Cargo 1.97.1 (c980f4866),
unchanged src/node115-db/Cargo.lock. Run the first test command on the
base with only tests/restore.rs from this change, then all three with
src/db_home/restore.rs applied as well. Logs start at the test executable
to omit build paths. Fixtures use temporary files, host cp/mv and an
injected clock. No captured execution or database access.

```bash
mkdir -p work/w6/sidecar/tmp
export TMPDIR="$PWD/work/w6/sidecar/tmp" CARGO_TARGET_DIR="$PWD/work/w6/sidecar/target"
cargo +stable test --locked --offline --manifest-path src/node115-db/Cargo.toml --test restore sidecar -- --test-threads=1
cargo +stable test --locked --offline --manifest-path src/node115-db/Cargo.toml --test restore --test restore_publication -- --test-threads=1
cargo +stable test --locked --offline --release --manifest-path src/node115-db/Cargo.toml --test restore --test restore_publication -- --test-threads=1
```

[Before](before.txt) 3/4 passed. The final missing source produced only
ENOENT after three blocked destination attempts. [After](after.txt) 4/4
passed including recovery on each retry and exhaustion without height
publication. [Debug](suite.txt) and [release](release.txt) each passed 13/13.

The offline io::Error retains the last ErrorKind and includes its message.
Wrapping it removes direct raw_os_error() access. Native unwrap behavior,
error object layout and byte identity remain unmeasured. No gate change.
Next check the separate pre-retry source rejection at 0x1505f1a.

## #3910 follow-up · inspectable final error

The results above and the original five text files are from
`f02ee5ef027536e26e3bc6842c00b56be7e69a49`. [Fresh checks](recheck.txt)
use the strengthened test on `a35b8a47574cab6dd443e524cb670c3620955c90`.
Baseline returned only ENOENT. The earlier patch passed the text check
but lost the cause. Each failed 1 of 4 sidecar tests (exit 101).
The corrected offline model wraps the last copy error and formats the
schedule on display. Downcasting `Error::source(&error)` to `io::Error`
recovers errno 2. The outer error retains NotFound and has no direct
errno. The earlier failures, marker and height behavior are unchanged.

### Static check

The original target.txt reproduced byte for byte. [Additional bytes](error.txt)
follow the last error from 0x1561424 through 0x14cc980 → 0x14cc070.
The object stores the error at +0x38. At 0x1456af7 the accessor through
0x63fa3b0 → 0x14cb640 returns this field and table 0x63f8f58.
The single argument at 0x43b857 dispatches through 0x1455e50 and
0x63f8f78 to [std::io::Error Display](../../../../docs/PROGRESS.md)
at 0x5ca84b0. The OS path calls __xpg_strerror_r and formats 0x43d45c.
The three delays fall within the ordinary decimal range bounded by
0x459b50 and 0x459298.

At 0x15614a1 the formatter builds a string. The call at 0x15614af
passes it to 0x14cbdd0 → 0x14cc590, which stores three words.
0x15614c1 reloads the last error and 0x15614d0 drops it through
0x63fa3a8 → 0x14cb850. This suggests a flattened native diagnostic.
Preserving the cause is an offline API choice. The exact caller panic,
other locales, runtime behavior and binary identity remain unverified.

Repeat the static block above for error.txt with the same digest line,
omitting the version and FDE lines and replacing the relocation filter
and the two range lists in order with

```text
000000000(63f8f78|63fa3a8|63fa3b0|64df6e8|64df6f0|64df720|64e02e0|64e22f0)[ ]
14cc9b6:14cc9c3 14cc075:14cc080 14cc09a:14cc09f 14cb640:14cb64c 1456af4:1456b48 1455e50:1455e60 5ca84fc:5ca8506 5ca853b:5ca854d 5ca8681:5ca86b7 14cbe0b:14cbe16 14cc595:14cc5a0 14cc5ba:14cc5d0 14cb866:14cb886 15ea34a:15ea35b 15ea37a:15ea3c3
43b857:43b859 43d45c:43d46d 450180:450188 459298:4592a0 459b50:459b58
```

### Offline reproduction

Use the sidecar test command above with LC_ALL=C on each version of
src/db_home/restore.rs and the same final tests/restore.rs. For the
display trace only, print the error, outer and source raw_os_error()
and kind after the assertions in a scratch copy and run
`--test restore exhausted_sidecar -- --nocapture --test-threads=1`.
The [publication study](../../RE-009-node115-restore-publication-staging/README.md)
pins both changed files. The old pins failed on the correction. Only
those two rows changed after the following checks.

```bash
p=research/work-items/RE-009-node115-restore-publication-staging
x=work/w6/review3910/fresh
mkdir -p "$x/tmp"
export LC_ALL=C TMPDIR="$PWD/$x/tmp" CARGO_TARGET_DIR="$PWD/$x/target"
for flags in '' --release; do
  cargo +stable test --offline --locked $flags --manifest-path src/node115-db/Cargo.toml --test restore --test restore_publication --test file_publication -- --test-threads=1
done
python3 -B "$p/verify.py"
```

The three suites passed 24/24 each profile. In a separate copy under
$x with sibling src/node115-* dependencies linked, copy base_proof.rs
to src/node115-db/tests/ and run from $x
`cargo +stable test --offline --locked --manifest-path src/node115-db/Cargo.toml --test base_proof`
(2/2). An initial scratch copy lacked the transitive startup-admission
link. Rust 1.95.0 was unavailable. In the scratch copy of mutations.py
replace only `"+1.95.0"` with `"+stable"` (1.97.1), then run
`python3 -B mutations.py "$CARGO_TARGET_DIR"` from $x. All five mutants
failed exactly their expected test.

verify.py stopped importing Capstone. NumPy was also unavailable.
Independently compared every records.json extents triple to the first
three FDE TSV columns and every observed hex string to the SHA-checked
ELF at VA minus 0x1000 for code, minus 0x2000 at 0x648b888 and VA
elsewhere for data. All matched. This leaves instruction decoding,
emulation, reachability and binary mutation controls unrepeated.
No captured execution or gate change.

## Integration replay on Linux x86-64

With Rust 1.95.0 the restore, restore_publication and file_publication
tests passed 24/24 using the locked offline command above. Capstone 5.0.7
was available on the integration host. The [verification log](verify.log)
records the independent replay of all 13 extents, 137 instruction and 15
data facts, the 932 rejected mutations and the original records comparison.

```sh
python3 -B research/work-items/RE-009-node115-restore-publication-staging/verify.py
```

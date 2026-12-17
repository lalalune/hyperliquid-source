# RE-001 #3906 | What survives a failed second read?

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Final base 38362773bb6113736a7bf2a6af2315667fafc6ae has identical node115-base inputs.
Source base c724ca43723a9efe801453ba760e398dc8e424ce. This extends the
[parent timestamp analysis](../README.md) through the specific loader
called at 0x57d2d51. [Selected instructions and data](static.log) use
linked ELF VAs. Subtract 0x1000 for text file offsets. The listed strings
have equal VAs and offsets. No operand masks or captured execution.

## Observations and interpretation

* At 0x57d2ce0 the timestamp call follows the cadence gate. Tag 1 drops
  the temporary error and returns false via 0x57d2cef without storing into
  the tracker. Thus an absent file here preserves even an earlier error.
* A newer timestamp reaches 0x50db930. Its regular-file check through
  0x64e0950 performs up to two more metadata probes. Either error or a
  nonregular mode yields false at 0x1500d20. The loader then builds
  `missing file: {}` and stores tag 0x8000000000000001 at 0x50db9f9.
* In the text arm, a failed read through 0x64e09c0 takes the
  `read_to_string` wrapper at 0x50dd4f0. A decode failure at 0x5257cb0
  takes the `serde_json::from_str` wrapper at 0x50dd610. For example,
  after a successful parse, a trailing byte above space takes 0x5257d9a
  and sets the error tag at 0x5257dba. Both wrappers return through the
  same loader tag as a missing file.
* On that tag, 0x57d2d69 falls through to reporting, then replaces only
  the stored error at +0x58. Success alone replaces the 40 bytes at +0x18,
  advances +0x60..+0x6b and clears the error. This permits another try
  at the same stamp. Caller 0x4fbb706 checks the error regardless of AL.
  After reporting it still tests two flags before accessing the cached
  payload at owner +0x20. Retention does not guarantee unconditional use.
* The update template at 0x432625 includes path and error. At 0x57d2de2
  the formatter for this entire argument is 0x582a220, also selected
  at 0x4fbb76d for cached failures. Its budget is 0x2710 bytes. Vtable
  slot 0x64b0ed8 resolves to 0x14cd3b0, which backs up across UTF-8
  continuation bytes on overflow. Zero remaining after formatting adds
  the five bytes at 0x9365e2 even on an exact fit.

## Rust and checks

The existing tracker already preserves the value and stamp. Only the
update report lacked LimitedDisplay. The original error remains available.
The integration test removes a temporary file before and after sampling,
then retries invalid UTF-8, a rejected token and a valid replacement at
one stamp. The supplied u8 parser is a control for the decoder result.
The second test injects errors around the full report's byte boundary.

[Blocked](blocked.log) records the refreshed manifest failure with the
checkout prefix removed. Offline Cargo lacks the locked futures-core
0.3.34 for optional supervision. In ignored work only, use the prior
committed manifest and lock unchanged with refreshed source and tests.
The manifest delta adds optional supervision dependencies and their
feature. This produces unexpected-cfg warnings and leaves the refreshed
lock and pinned compiler for integration. [Before](before.log) shows
exit 101 and 10000 vs 10005. [After](after.log) shows 5 integration,
9 unit and 8 existing selector/formatter controls passing. Rust logs
start at the test runner, omitting build output and warnings.

From the root after make index fde-index, GNU binutils 2.42, Python
3.12.3, cargo 1.97.1 (c980f4866), rustc 1.97.1 (8bab26f4f).
Inspect full disassembly for the ranges excerpted in static.log.

```bash
p=research/work-items/RE-001-node115-foundation-modified-time/second-read
elf=artifacts/node/115/hl-node
sha256sum "$elf"
readelf -rW "$elf" | grep -E '^0+(64e0(008|930|948|950|9c0|a10|b18)|64b0ed8|64dfc28) '
while read -r start end; do
  awk -v a="$start" -v b="$end" '$1==a && $2==b {print}' work/index/node-115-fde.tsv
  objdump -dw -Mintel --start-address="$start" --stop-address="$end" "$elf"
done < <(sed -n 's/^\(0x[0-9a-f]*\)\.\.\(0x[0-9a-f]*\)$/\1 \2/p' "$p/static.log")
python3 -B -m unittest -v tests.test_foundation_file_value_115 tests.test_foundation_file_value_placement_115
w=work/w8second
mkdir -p "$w/tmp"
export CARGO_TARGET_DIR="$PWD/$w/target" TMPDIR="$PWD/$w/tmp"
cargo +stable test --locked --offline --manifest-path src/node115-base/Cargo.toml --test file_mod_time -- --test-threads=1
```

Run the fallback from the same shell with a fresh work directory.

```bash
b=4b57a642b8a5a6c88d9ce2615250aa4c0107a62d
m=$w/src/node115-base
mkdir -p "$m"
for f in Cargo.toml Cargo.lock; do git show "$b:src/node115-base/$f" > "$m/$f"; done
for dir in src/node115-* src/node-runtime; do
  if [ "$dir" != src/node115-base ]; then ln -s "$PWD/$dir" "$w/src/"; fi
done
ln -s "$PWD/src/node115-base/vendor" "$m/"
cp -r src/node115-base/{src,tests} "$m/"
s=src/node115-base/src/file_mod_time_tracker.rs
run_tests() { cargo +stable test --locked --offline --manifest-path "$m/Cargo.toml" --test file_mod_time -- --test-threads=1; }
git show c724ca43723a9efe801453ba760e398dc8e424ce:"$s" > "$m/src/file_mod_time_tracker.rs"
run_tests || test "$?" = 101
cp "$s" "$m/src/"
run_tests
cargo +stable test --locked --offline --manifest-path "$m/Cargo.toml" --lib -- file_mod_time_tracker:: limited_display:: file_value:: file_read:: metadata_probe::
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Only selected normal returns are traced. No claim for logger delivery,
unwind, binary codec, payload schema, compiled identity or progress gates.
Next identify the caller flags at 0x4fbb797 and 0x4fbb79d.

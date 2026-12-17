# RE-001 #3906 | Keyed critical-message ignore handling

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Before and controls on b8cd80bb81f82a8a8ddd4bb9a23e6ea929b11457.
Candidate on 2e441b02337070c7b45794a0d6b21af5eeccaec8. The intervening
base crate delta only touched latency guards and their tests.
Final replay on c3eaab2e8a7289616510d68bb90ba4dff3e9214f reproduced the static trace and all three passing runs.

## Observations

[Selected bytes](static.log) use linked ELF VAs, no masks. See the full
[handler](../../RE-001-node115-critical-message-repeat-throttle/handler.gnu.txt)
and [caller](../../RE-001-node115-critical-message-repeat-throttle/caller.gnu.txt).
The caller forces SIL to one for nonzero AL and passes SIL in R9B.
The handler saves that byte after the location at stack +0x168. Entry
0x15550f0 compares line, file length, bytes via bcmp and the byte at
row end−0x40. Tag 2 skips insertion. Otherwise the 88-byte row gets
the key, 300 and 1 second gates and zero count before 0x1509d6e.

A double miss jumps to 0x150a083 and saturates without reaching the
matcher at 0x1509f76. A long hit skips the short exchange. On an ignore
match, 0x150a3b2 reuses the saved key (+0x150) and table (+0x178,
owner +0x140). Both occupied and insertion tails clear only the selected
date. Only short restores the drained count (0x150a3e9).

## Interpretation and limits

`RepeatThrottle` now retains a `crit_msg::RepeatState` per effective key.
Both APIs use this row. The old three-way result projects the no-match
case. Holding the row across the lazy matcher assumes normal return and
no intervening table mutation. This models the occupied relookup. The
binary also has a vacant fallback at 0x150a7a0. Whether it can occur
during real formatting or accounting remains open. No rule decoding,
statistics, refresh I/O, global locking, runtime or layout equivalence
claim. Saturation remains covered in the shared state test. No gate change.

## Reproduction

From the repository root after index and fde-index. [Before](before.log)
retains the baseline, test-only compiler errors and two independent
mutations of the candidate. Run the integration command with only the test
diff on the baseline, then separately replace `first || second` with
`second` or `record_with_ignore(now, matches)` with
`record_with_ignore(now, || false)` in repeat_throttle.rs. All three
exited 101. [After](after.log) retains test sections, omitting build
output including unused patch, vendored lifetime and cfg warnings.

The existing standalone Fx test probe includes repeat_throttle.rs
directly. Its crate root lacked crit_msg (E0432 with the candidate).
Adding that one module import to support.rs and updating its checksum
restores the four probe tests. For the negative run use baseline support.rs.
Stable debug tests only. The pinned 1.95.0 LTO comparison remains untested.

```bash
w=work/keyed-ignore
mkdir -p "$w"
export CARGO_TARGET_DIR="$w/target"
cargo +stable test --locked --offline --manifest-path src/node115-base/Cargo.toml --lib repeat
cargo +stable test --locked --offline --manifest-path src/node115-base/Cargo.toml --test crit_msg_repeat
set -eu
p=research/work-items/RE-001-node115-foundation-critical-repeats
w=work/keyed-ignore
d=$w/target/debug/deps
cp src/node115-base/src/cadence.rs "$w/"
sed '1s@^//!@//@;s/std::collections::HashMap/rustc_hash::FxHashMap as HashMap/' src/node115-base/src/repeat_throttle.rs > "$w/body.rs"
rustc +stable --edition=2021 --crate-name rustc_hash --crate-type rlib --cfg 'feature="std"' src/node115-base/vendor/rustc-hash-2.1.1/src/lib.rs --out-dir "$w"
probe() {
    rustc +stable --edition=2024 -L "dependency=$d" --extern "node115_base=$(echo "$d"/libnode115_base-*.rlib)" --extern "chrono=$(echo "$d"/libchrono-*.rlib)" --extern "rustc_hash=$w/librustc_hash.rlib" --test "$w/support.rs" -o "$w/checks"
}
cp "$p/support.rs" "$w/"
probe
"$w/checks" repeat_throttle:: --test-threads=1

set -eu
elf=artifacts/node/115/hl-node
p=research/work-items/RE-001-node115-critical-message-repeat-throttle
w=work/keyed-ignore
sha256sum "$elf"
python3 -V
objdump --version | head -1
python3 -B - <<'PY'
import runpy, capstone
print('Capstone', capstone.__version__)
m = runpy.run_path('research/work-items/RE-001-node115-foundation-critical-repeats/verify.py')
v = m['context'](m['load_image']())
print(len(v['sites']), 'site checks and mutations passed, tick SHA256', v['tick_sha256'])
PY
for q in downstream ignore-match ignore-refresh; do
    file=after.log
    if test "$q" = ignore-refresh; then file=static.log; fi
    python3 -B "$p/$q/verify.py" > "$w/$q.log"
    cmp "$w/$q.log" "$p/$q/$file"
    sha256sum "$w/$q.log"
done
grep -E '^0x(1509b70|1544990|15550f0)' work/index/node-115-fde.tsv
readelf -rW "$elf" | grep -E '00000000064(df9f8|e0af8|e0008) '
for pair in '1544990 1544af2' '15550f0 155543c' '1509b70 150acf5'; do
    set -- $pair
    objdump -d -Mintel -w --start-address=0x$1 --stop-address=0x$2 "$elf"
done | grep -E '^ (15449(ed|f0|f2|f8)|1544a(43|47|59)|1555(278|2e4|2e8|2f2|308|31f|323|398)|1509(b81|bc3|bcb|c2f|c3a|c44|c4e|cdb|cfe|d18|d2f|d46|d7d|d8b|d94|da0|da6|dae|f76)|150a(083|08d|091|095|399|3a2|3aa|3b2|3bf|3dc|3e2|3e9|835|858|874|88b|8a2|8cf|8d5)):'
```

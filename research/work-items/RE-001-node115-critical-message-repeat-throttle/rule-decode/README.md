# RE-001 #3906 | What reaches the critical-message matcher?

Foundation, Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline b926ab00ff8d89e82b1f4030904f9d8386d6dbb2, replayed on
9e8c24c156a2628b4485b21f6cf48789fb932047. The prior tracker trace
129ead20411942777b1aa24818841b8cbc8f30b9 supplied the reader lead.

## Static observations

[Selected bytes](static.log) use linked ELF VAs. Subtract 0x1000 for text,
0x2000 for the field table and zero for literals. Range headers are unwind
extents from the #115 index. Only the listed instructions are exported.

* Both 0x154a535 (crit_msg_ignore initializer) and 0x1549b79 (reload)
  call 0x15039e0. The failed rmp suffix comparison at 0x1503b43 reaches
  the text path. Successful read → 0x1574840 → 0x15959f0 (requires '[')
  → 0x151af40. At 0x151b008 the latter passes Ignore, length 6, and two
  descriptors at 0x63fc178. Relocations plus lengths identify **until**
  (5) and **required_matches** (16). The binary sibling passes
  CritMsgIgnores to 0x149ede0. Its grammar is outside this result.
* 0x1597f10 and 0x1597f19 separate sequence and map. For a sequence,
  0x15982d3 reads the timestamp first and 0x159843b reads the string
  array second. Missing entries reach 0x159875d/0x15987f3. 0x15767d0
  requires a closing bracket after both and distinguishes a trailing
  comma from extra content.
* For a map, the key reader uses slot 0x64e08f8 before exact length and
  XOR checks. Little-endian 0x69746e75 plus 0x6c spells until. The two
  eight-byte immediates at 0x1598093/0x15980a4 spell required_matches.
  A nonzero saved date or vector capacity other than signed MIN branches
  to duplicate-field formatting **before checking the colon**. Even an
  empty vector counts as present. At map end the zero date is checked
  first, then the capacity sentinel. Templates 0x4325c4 and 0x43351a
  distinguish missing and duplicate. Unrecognized names still require
  a colon and a successful value skip (0x159812b). Only zero loops back.
* Map calls 0x15981bc and 0x1598206 use the same readers as the sequence.
  0x15961f0 requires a quote, then 0x15711c0 uses the
  [fixed timestamp items](../../RE-012-date-time-display-115/fixed-items/).
  0x1595740 requires an array. Its visitor 0x151b390 appends 24-byte
  results of 0x1596700, which checks for a quote and copies nonempty
  decoded bytes via memcpy. Map success stages the vector at stack +0x60
  and date/clock at +0x78/+0x7c. Stores at 0x1598680..0x159868c put
  them at record +0 and +24. This connects the field names to the
  [matcher](../ignore-match/) independently of source layout.

## Effects and Rust interpretation

A bad record sends signed MIN to 0x151b024. The visitor walks the
already accepted 40-byte prefix and nested 24-byte allocations for
cleanup. Even if sequence closing also fails, 0x1595b21 and 0x1595c51
save and restore the original error. After successful array decode,
0x1574905..0x1574924 permits only bytes 9, 10, 13 and 32 (bitset
0x100002600). Other trailing data replaces success with error 0x16
and drops the candidate. 0x1503c14 wraps the error. Initialization
falls back to vector (0,8,0) with error at +0x48. Reload instead stores
the error at +0x48 and returns false without replacing the vector or
loaded timestamp. No partial prefix reaches the matcher.

The existing standalone tracker codec in
`src/node115-date-time-display/src/ack_codec.rs` now uses the reconstructed
Timestamp reader for Ignore. A rule needs a strictly later cutoff
(signed date, unsigned seconds and fraction) and all case-sensitive
substrings in the formatted text. Any rule suffices. The [check](check.rs)
connects JSON decode to the real reconstructed TrackedFile with synthetic
metadata and injected contents. The reporting accessor observes the
cache in this test. No handler reporting behavior is inferred from it.

## Offline replay

From repository root after make index fde-index, Bash, Python 3.12.3,
GNU binutils 2.42, Capstone 4.0.2 for the prior matcher check. The
[log](offline.log) retains stdout and selected expected errors. The
existing ack-document build uses locked offline node-runtime dependencies,
rustc -O with overflow checks and inline threshold 135. Base uses debug
Cargo. Dependency cfg, lifetime and unused-code warnings omitted.

```bash
set -eo pipefail
p=research/work-items/RE-001-node115-critical-message-repeat-throttle
d=$p/rule-decode
w=work/w8decode
b=artifacts/node/115/hl-node
mkdir -p "$w"
python3 "$p/ignore-match/verify.py" > "$w/match"
cmp "$w/match" "$p/ignore-match/after.log"
awk '/^ / {sub(/:$/, "", $1); print $1}' "$d/static.log" > "$w/points"
{
sha256sum "$b"
readelf -rW "$b" | grep -E '^000000000(63fc178|63fc188|63fbf80|64e08f8|64df4a0|64df508|64df9f8) '
for pair in 63fa178:32 465af8:11 451ee0:16 468089:34 4325c4:20 43351a:22 46587f:15 4659d7:17; do
    xxd -s 0x${pair%:*} -l ${pair#*:} "$b"
done
awk '{for(i=1;i<=NF;i++) print "^ " $i ":"}' "$w/points" > "$w/filter"
while read -r start end rest; do
    echo "$start $end"
    objdump -dw -Mintel --start-address="$start" --stop-address="$end" "$b" |
        grep -Ef "$w/filter" | sed -E 's/ <.*//;s/[[:space:]]+/ /g'
done < <(grep -E '^0x(15039e0|1507f10|151af40|151b390|1549950|154a360|15711c0|1574840|1575400|15767d0|1595740|15959f0|15961f0|1596700|1597e80)\s' work/index/node-115-fde.tsv)
} > "$w/static"
cmp "$w/static" "$d/static.log"
cat > "$w/run.py" <<'PY'
from pathlib import Path
from subprocess import run
import runpy

d = Path("research/work-items/RE-001-node115-critical-message-repeat-throttle/rule-decode")
w = Path("work/w8decode")
root = w / "build"
root.mkdir(exist_ok=True)
ack = Path("research/work-items/RE-012-date-time-display-115")
build = runpy.run_path(str(ack / "ack-document/replay.py"))["build"]
cmd = build(root, d / "check.rs", binary=True)
base = w / "base/debug"
cmd += ["-L", f"dependency={base}/deps", "--extern", f"node115_base={base}/libnode115_base.rlib"]
run(cmd, check=True)
run([root / "check", w / "sample"], check=True)
src = Path("src/node115-date-time-display/src/ack_codec.rs")
test = (d / "check.rs").read_text().replace("../../../../src/", str(Path("src").resolve())+"/")
test = test.replace(str(src.resolve()),"variant.rs")
(w / "check.rs").write_text(test)
cmd[cmd.index(d / "check.rs")] = w / "check.rs"
from subprocess import check_output
for label, text in [
    ("before", check_output(["git","show",f"b926ab00ff:{src}"],text=True)),
    ("inclusive", src.read_text().replace("sample < key", "sample <= key")),
    ("any-fragment", src.read_text().replace(".all(", ".any(")),
]:
    (w / "variant.rs").write_text(text)
    result = run(cmd, capture_output=True, text=True)
    if label == "before":
        assert result.returncode and "E0432" in result.stderr
    else:
        result.check_returncode()
        result = run([root / "check", w / "sample"], capture_output=True, text=True)
        assert result.returncode == 101 and "assertion failed" in result.stderr
    print(label, result.returncode, next(x for x in result.stderr.splitlines() if x.startswith(("error[", "assertion failed"))))
cmd = build(root,ack / "ack-codec/check.rs", binary=True)
run(cmd,check=True)
run([root / "check"], check=True)
PY
{
export RUSTUP_TOOLCHAIN=stable CARGO_TARGET_DIR="$PWD/$w/base"
cargo +stable -V
rustc +stable -V
cargo +stable build --locked --offline --manifest-path src/node115-base/Cargo.toml --lib
cargo +stable test --locked --offline --manifest-path src/node115-base/Cargo.toml --test file_mod_time --test crit_msg_repeat -- --test-threads=1
python3 -u "$w/run.py"
} > "$w/results"
cmp "$w/results" "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Baseline import failed as expected. Inclusive expiry and any-fragment
mutations in private source copies each failed a distinct assertion.
The acknowledgement result is a regression check only. No captured
execution, exact error-position claim, compiled-byte comparison, masks,
ABI, integrated node wiring or gate credit. The codec is built by the
packet harness, outside the display crate's default module graph.
Next trace the MessagePack element visitor below 0x149ede0.

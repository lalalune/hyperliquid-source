# RE-001 #3906 | Which format reaches the ignore tracker?

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 733b2cacf8184e6791b46a1b5546e60ea8fc1866. The off-main investigation
322e61826f448e0be26ad339db5a912371b3cf54 supplied JSON leads.
[Polling](../ignore-refresh/) leaves the reader as a call boundary.

## Evidence

**The observed constructor selects JSON.** The [initializer](../../RE-015-alert-tracker-init-115/)
uses label descriptor 0x63fbf80 and template 0x43ec01. Its last literal
appends .json after crit_msg_ignore. The pointer and length in R13/R14
feed 0x154a535 and tracker +8/+16 on success. Reload takes those words
into R15/R12 at 0x1549af2 and calls the same 0x15039e0 at 0x1549b79.
Slot 0x64e0948 leads to 0x1500c10. A leading ~/ changes the prefix
(template 0x43aa84), preserving the suffix. After the file check,
the last component is scanned backwards. No dot, a leading dot alone
or a failed three-byte ASCII-insensitive rmp comparison takes 0x1503b89.
Only a match takes 0x1503b45. No content sniffing or decode retry
appears here. An alternate .rmp path is a reader fixture. No such
path was found flowing from this constructor.

[Selected instructions and data](static.log) use linked ELF VAs.
Subtract 0x1000 for text and 0x2000 for relocated descriptors. Literal
VAs equal file offsets. Headers are unwind ranges, not CFG boundaries.

* Text success calls 0x1574840. The trailing mask 0x100002600 permits
  tab, LF, CR and space. The outer array reader 0x15959f0 reaches
  0x151af40. At 0x151b008 the name Ignore accompanies the relocated
  until and required_matches pair. 0x1597f10/19 separate array and
  object. Both routes call 0x15961f0 for the timestamp and 0x1595740
  for the array of strings (0x151b414 → 0x1596700).
* Binary success initializes depth 32 and passes CritMsgIgnores,
  length 14, to 0x149ede0. This bypasses its length-10 special case.
  The 0x90..0x9f marker path masks four count bits and decrements
  depth. 0x149f065 calls 0x151c470, which caps initial reservation
  at 0x6666 times 40 bytes. Each 0x151c538 call reads one record.
  Signed MIN diverts to error handling before appending. On tag 9
  the file reader copies the vector and goes to cleanup without
  requiring exhaustion of the byte slice.
* At 0x14aaab0, fixarray records reach the Time reader 0x149f8d0
  then 0x14a9ad0. Empty and one-element records branch away early.
  A count above two reaches 0x14abb1a with error tag 4 and count 2.
  Fixmap keys compare five bytes (0x69746e75 and 0x6c little endian)
  or all 16 bytes at 0x451ee0. Tags 0 and 1 lead to the same readers
  via 0x14aad8a and 0x14aad2d. The saved date and capacity guard
  duplicate fields. Missing and duplicate templates are distinct.
  Unknown values call 0x14b1920. Nested fixarrays decrement depth,
  fail at zero (tag 8), and recursively consume each child.
* The fixstr time path calls 0x1571050 via 0x149fe68. This and JSON
  0x15711c0 use the same [items](../../RE-012-date-time-display-115/fixed-items/)
  at 0x6405668..0x6405818, parser 0x1620be0 and slot 0x64e1260.
  The second field's fixarray reaches 0x151bb50. Its 24-byte entries
  come from 0x14b1f30. Fixstr passes the same validation slot 0x64dfca8
  as Time, then 0x152fce0 allocates and copies nonempty bytes.

## Offline replay

Change types: non-ui

Proof of change: The base lacks decode_ignore_file. The new entry in
`src/node115-date-time-display/src/ack_codec.rs` shares path dispatch
and binary setup with acknowledgements. [check.rs](check.rs) joins
it to the existing TrackedFile through the load callback using synthetic
files under work/. Error conversion in this callback is test-only.

Test results: [offline.log](offline.log) retains the baseline import
failure, two private mutation failures, cross-format cases, cache retry,
acknowledgement regression and four base tests. A failed second record
preserved the prior cache. Repair at the same timestamp succeeded.

Runtime logs: Static and offline only. From repository root after
make index fde-index, Bash, Python 3.12.3, GNU binutils 2.42.
The existing ack-document build uses node-runtime's locked offline
dependencies and rustc -O with overflow checks and inline threshold 135.
Base uses its own locked debug build. Stable 1.97.1 was available here,
1.95.0 was absent. Dependency and unused-code warnings omitted.
The static replay uses the retained addresses to select instructions
from fresh FDE disassembly. No byte masks.

```bash
set -eo pipefail
d=research/work-items/RE-001-node115-critical-message-repeat-throttle/read-format
w=work/w8format
mkdir -p "$w/build"
awk '/^0x/{if(n++)print "";next} /^ /{sub(":","",$1);printf "%s ",$1} END{print ""}' "$d/static.log" > "$w/points"
b=artifacts/node/115/hl-node
{
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
sha256sum "$b"
readelf -rW "$b" | grep -E '^000000000(63fbf80|63fc178|63fc188|64e0938|64e0948|64e0950|64e09b8|64e09c0|64dfca8|64df508|64e1260) '
for pair in 43ec01:34 43aa84:6 63f9f80:16 46587f:15 4659d7:17 465af8:11 63fa178:32 459f78:4 463ac4:5 451ee0:16 4325c4:20 43351a:22; do
    xxd -s 0x${pair%:*} -l ${pair#*:} "$b"
done
awk '{for(i=1;i<=NF;i++) print "^ " $i ":"}' "$w/points" > "$w/filter"
while read -r start end rest; do
    echo "$start $end"
    objdump -dw -Mintel --start-address="$start" --stop-address="$end" "$b" |
        grep -Ef "$w/filter" | sed -E 's/ <.*//;s/[[:space:]]+/ /g'
done < <(awk 'NR==FNR{a["0x"$1];next} $1 in a' "$w/points" work/index/node-115-fde.tsv)
} > "$w/static"
cmp "$w/static" "$d/static.log"
export RUSTUP_TOOLCHAIN=stable
cargo +stable build --locked --offline --manifest-path src/node115-base/Cargo.toml --target-dir "$w/base" --lib
{
echo "RE-001 #3906"
sha256sum "$b" src/node115-date-time-display/src/ack_codec.rs
cargo +stable -V
rustc +stable -V
python3 -u - <<'PY'
from pathlib import Path
from subprocess import run, check_output
import runpy

w = Path("work/w8format")
ack = Path("research/work-items/RE-012-date-time-display-115")
d = Path("research/work-items/RE-001-node115-critical-message-repeat-throttle/read-format")
root = w / "build"
build = runpy.run_path(str(ack / "ack-document/replay.py"))["build"]
cmd = build(root, d / "check.rs", binary=True)
base = w / "base/debug"
cmd += ["-L", f"dependency={base}/deps", "--extern", f"node115_base={base}/libnode115_base.rlib"]
src = Path("src/node115-date-time-display/src/ack_codec.rs")
probe = (d / "check.rs").read_text().replace("../../../../src/", str(Path("src").resolve()) + "/")
(w / "check.rs").write_text(probe.replace(str(src.resolve()), "variant.rs"))
variant = cmd.copy()
variant[variant.index(d / "check.rs")] = w / "check.rs"
for label, code in [
    ("base", check_output(["git","show",f"733b2cacf8184e6791b46a1b5546e60ea8fc1866:{src}"], text=True)),
    ("case-sensitive", src.read_text().replace("extension.eq_ignore_ascii_case(format)", "extension == format")),
    ("depth-33", src.read_text().replace("set_max_depth(32)", "set_max_depth(33)")),
]:
    (w / "variant.rs").write_text(code)
    r = run(variant, capture_output=True, text=True)
    if label == "base":
        assert r.returncode and "E0432" in r.stderr
        message = next(line for line in r.stderr.splitlines() if line.startswith("error["))
    else:
        r.check_returncode()
        r = run([root / "check", w], capture_output=True, text=True)
        assert r.returncode == 101
        detail = " ".join(r.stderr.split("panicked at ")[-1].splitlines()[1:])
        message = detail.split("note:")[0].strip()
    print(label, r.returncode, message)
run(cmd, check=True)
run([root / "check", w], check=True)
run(build(root, ack / "ack-codec/check.rs", binary=True), check=True)
run([root / "check"], check=True)
PY
} > "$w/offline"
cargo +stable test --locked --offline --manifest-path src/node115-base/Cargo.toml --target-dir "$w/base" --test file_mod_time --test crit_msg_repeat -- --test-threads=1 >> "$w/offline"
sed -i '${/^$/d;}' "$w/offline"
cmp "$w/offline" "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

This exercises the standalone codec through the existing packet build.
No default crate wiring, matcher integration, captured execution, ABI,
compiled-byte equivalence or gate claim. Exact diagnostics and other
MessagePack markers remain open. Next check whether bin8 values share
the string route for fragments and timestamps.

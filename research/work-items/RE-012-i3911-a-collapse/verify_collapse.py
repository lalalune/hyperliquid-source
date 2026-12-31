"""Compile the real delay report collision handler and follow its Vec relocation."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / "RE-012-i3911-a-savep"))
from verify_savep import (Driver, SHA256, compare, displacement, eh_frame_records,
                          image, require, row, sections, sha)

START = 0x477c6b0
CALL = 0x476be7d
CMP, FREE = 0x64df9f8, 0x64df4a0
FIELDS = [(137, CMP, "bcmp"), (217, FREE, "_rjem_sdallocx"),
          (339, CMP, "bcmp"), (417, FREE, "_rjem_sdallocx")]


def build(work, deps, units):
    source = (ROOT / "src/net-utils/src/rw_lock.rs").read_text()
    parts = [source[source.index(a):source.index(b)] for a, b in [
        ("pub struct WriterDelay", "impl WriterDelay"),
        ("fn collapse_report_runs", "#[derive(Debug)]\nstruct Samples")]]
    work.mkdir(parents=True)
    driver = work / "driver.rs"
    driver.write_text("""#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() { std::hint::black_box(collapse_report_runs as *const ()); }
""" + "".join(parts))
    lib, = deps.glob("libtikv_jemallocator-*.rlib")
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3",
                    "-Coverflow-checks=yes", "-Clto=thin", "-Csave-temps",
                    "-Crelocation-model=pie", f"-Ccodegen-units={units}",
                    "-L", f"dependency={deps}", "--extern", f"tikv_jemallocator={lib}",
                    "--out-dir", str(work), str(driver)], check=True)


def check(im, body, bindings):
    for edge, (off, dest, name) in zip(bindings, FIELDS, strict=True):
        require((edge["offset"], edge["kind"], edge["addend"], edge["symbol"]) ==
                (off, 9, -4, name), "wrong source relocation")
        require(body[off-2:off] == b"\xff\x15" and
                displacement(START, body, off) == dest == edge["slot"], "redirect")
        if dest == CMP:
            require(im.imports[dest] == name == edge["resolved"], "bcmp import")
        else:
            require(im.relative()[dest] == 0x635de30 == edge["resolved"], "allocator")


def caller(im):
    start, end = im.exact_fde(0x476be20)
    call = im.read(CALL, 5)
    require(start <= CALL < end and call[0] == 0xe8 and displacement(CALL, call, 1) == START,
            "collapse call")
    require(im.read(CALL - 5, 5).hex() == "488d7c2408" and
            im.read(CALL + 15, 9).hex() == "488b5424184883fa40", "length reload")
    return dict(start=start, end=end, call=CALL, destination=START)


def verify(work):
    im, units = image(), Driver(work)
    name, = (n for n in units.all if n.startswith("_ZN6driver20collapse_report_runs17h"))
    wrapper = units.func(None, (name, "", 0, 0, 2))
    require(wrapper[3] == b"\xe9\0\0\0\0", "outlined call")
    fn = units.child(wrapper, 1, "8dedup_by")
    obj, name, sec, src = fn
    rec = row(im, units, START, fn, 0)
    require(rec["comparison"] and rec["comparison"]["relocation_qualified"], "body")
    rec["bindings"] = []
    for off, kind, add, sym in obj.rela(sec):
        target = bytes.fromhex(rec["target"])
        slot = displacement(START, target, off)
        rec["bindings"].append(dict(offset=off, kind=kind, addend=add, symbol=sym[0],
                                    slot=slot, resolved=im.imports.get(slot, im.relative().get(slot))))
    check(im, bytes.fromhex(rec["target"]), rec["bindings"])
    fde, = (f for f in eh_frame_records(im.blob, sections(im.blob))[1] if f["start"] == START)
    require(fde["lsda"] is None and ".gcc_except_table." + name not in obj.data, "unexpected LSDA")
    return dict(target_sha256=SHA256, caller=caller(im), record=rec), src


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path)
    parser.add_argument("--deps", type=Path, help="build in a new directory using these release deps")
    parser.add_argument("--units", type=int, default=16)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if args.deps:
        build(args.work, args.deps, args.units)
    data, src = verify(args.work)
    for name, result in [("records.json", json.dumps(data, indent=2, sort_keys=True) + "\n"), ("rebuilt.hex", src.hex() + "\n")]:
        if args.write:
            (HERE / name).write_text(result)
        else:
            require((HERE / name).read_text() == result, name)
    print(HERE.name, SHA256)
    print(hex(START), len(src), "bytes,", data["record"]["comparison"]["raw_equal_bytes"], "raw equal")
    for binding in data["record"]["bindings"]:
        print(binding["offset"], binding["symbol"], hex(binding["slot"]), binding["resolved"])

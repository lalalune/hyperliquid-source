"""Build the retracement probe and compare its indented-JSON writer with 0x2915860 of node #115.

Run from the repository root: python3 research/work-items/RE-005-i3912-retracement-pretty-shared/compare.py DIR --build
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare as masked_compare  # noqa: E402


def load(packet, script):
    spec = importlib.util.spec_from_file_location(packet + "." + script, HERE.parent / packet / script)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


R = load("RE-010-alt-action-serializers", "rebuild.py")
SPOT = load("RE-005-i3912-spot-deploy-rmp", "check.py")
require = R.require
HARNESS = Path("research/work-items/RE-010-alt-action-serializers/harness")
TARGET, SIZE, FIELDS = 0x2915860, 999, None
PATHS = [
    (0x2916700, 0x2916807, 0x293b730),
    (0x293b730, 0x293b78a, 0x2915860),
]
PX_WRITER = 0x2837720
PX_CALLERS = (0x28e4b90, 0x28f20d0, 0x2915860)


def build(out, units=16, probe=None):
    require(not out.exists(), "use a fresh build directory")
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        tree = Path(tmp)
        shutil.copytree(ROOT / HARNESS, tree / HARNESS, ignore=shutil.ignore_patterns("target"))
        (tree / "src").symlink_to(ROOT / "src")
        itoa = Path("research/work-items/RE-012-node115-tuple-line-writers")
        (tree / itoa).symlink_to(ROOT / itoa)
        shutil.copy(probe or HERE / "probe.rs", tree / HARNESS / "src/bin/probe.rs")
        env = dict(os.environ, CARGO_INCREMENTAL="0", RUSTFLAGS="-C save-temps",
                   CARGO_TARGET_DIR=str(out.resolve()), CARGO_PROFILE_RELEASE_CODEGEN_UNITS=str(units))
        subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
                        "--target", R.TRIPLE, "--manifest-path", str(tree / HARNESS / "Cargo.toml"),
                        "--bin", "probe", "--", "-Ccodegen-units=%d" % units], env=env, check=True)


def extract(out):
    fs = {}
    for path in sorted((out / R.TRIPLE / "release/deps").glob("probe-*.o")):
        if path.read_bytes()[:4] == b"\x7fELF":
            for name, body, fields in R.read_object(path)[0]:
                fs[name] = path, body, fields
    names = [n for n in fs if "probe..Retracement$u20$as" in n]
    sizes = sorted(len(fs[n][1]) for n in names)
    print("probe Retracement writers", sizes)
    pretty = [n for n in names if len(fs[n][1]) == SIZE]
    require(len(pretty) == 1, "one 999-byte writer")
    return pretty[0], fs


def location(obj, name, offset):
    with obj.open("rb") as f:
        elf = ELFFile(f)
        table = elf.get_section_by_name(".symtab")
        rel, = [r for r in elf.get_section_by_name(".rela.text." + name).iter_relocations() if r["r_offset"] == offset]
        sym = table.get_symbol(rel["r_info_sym"])
        data = elf.get_section(sym["st_shndx"])
        file_ref, = elf.get_section_by_name(".rela" + data.name).iter_relocations()
        file_sym = table.get_symbol(file_ref["r_info_sym"])
        start = sym["st_value"]
        _, size, line, col = struct.unpack("<QQII", data.data()[start:start + 24])
        begin = file_sym["st_value"] + file_ref["r_addend"]
        path = elf.get_section(file_sym["st_shndx"]).data()[begin:begin + size]
        return path.decode(), line, col


def instructions(im, start):
    import capstone
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    return list(cs.disasm(im.body(start), start))


def callers(im):
    for start, site, dest in PATHS:
        ins, = [i for i in instructions(im, start) if i.address == site]
        require(ins.mnemonic == "call" and int(ins.op_str, 16) == dest, "caller path")
        print("path", hex(start), hex(site), ins.mnemonic, hex(dest))
    keys = [i for i in instructions(im, 0x293b730) if i.mnemonic == "lea" and "rip" in i.op_str]
    require(im.at(im.operand(keys[0].address, 3), 11) == b"retracement", "field key retracement")
    print("field key", hex(keys[0].address), "retracement")
    for c in PX_CALLERS:
        hits = [i.address for i in instructions(im, c) if i.mnemonic in ("call", "jmp") and i.op_str == hex(PX_WRITER)]
        require(hits, "px writer caller")
        print("px writer", hex(PX_WRITER), "reached from", hex(c), "at", [hex(h) for h in hits])


def dynamic(im):
    rela, = [s for s in im.sections if s["name"] == ".rela.dyn"]
    rows = list(R.rows(im.at(rela["address"], rela["size"])))
    sym, = [s for s in im.sections if s["name"] == ".dynsym"]
    strings, = [s for s in im.sections if s["name"] == ".dynstr"]

    def name(index):
        pos, = struct.unpack("<I", im.at(sym["address"] + index * 24, 4))
        return im.at(strings["address"] + pos, 32).split(b"\0")[0].decode()
    return rows, name


def place(im, name, fs):
    obj, body, fields = fs[name]
    rows, dynname = dynamic(im)
    relative = {a: v for a, k, v in rows if k == 8}
    glob = {a: dynname(info >> 32) for a, info, v in rows if info & 0xffffffff == 6}
    placements = []
    for f, (kind, value) in fields:
        require(f["width"] == 4 and f["addend"] == -4, "relocation shape")
        dest = im.operand(TARGET, f["offset"])
        row = dict(f, destination=dest)
        if kind == "bytes":
            require(f["kind"] == R.PC32 and R.refers(im, TARGET, f["offset"], (kind, value)), "string bytes")
            row.update(bytes=bytes.fromhex(value).decode())
        elif kind == "data":
            path, line, col = location(obj, name, f["offset"])
            _, length, tline, tcol = struct.unpack("<QQII", im.at(dest, 24))
            tpath = im.at(relative[dest], length).decode()
            print("location", path, line, col, tpath, tline, tcol)
            require(path.endswith("/serde_json-1.0.154/src/ser.rs") and tpath.endswith("/serde_json/src/ser.rs")
                    and (line, col) == (tline, tcol), "panic Location")
            row.update(location=[tpath, tline, tcol])
        elif kind == "symbol" and f["kind"] == 9:
            if value == "memcpy":
                require(glob.get(dest) == "memcpy", "memcpy GOT slot")
            else:
                require(value.endswith("panic_const_add_overflow"), "panic symbol")
                msg = im.operand(relative[dest], 10)
                require(im.at(msg, 28) == b"attempt to add with overflow", "panic message")
            row.update(symbol=value)
        else:
            require(kind == "symbol" and f["kind"] == R.PLT32, "PLT32")
            _, code, rel = fs[value]
            masks = [u for u, _ in rel]
            require(len(im.body(dest)) == len(code) and
                    masked_compare(code, im.body(dest), masks)["relocation_qualified"], "helper body " + value)
            row.update(symbol=R.short(value), helper_size=len(code), helper_sha256=R.digest(code))
        placements.append(row)
    return placements


def link(body, placements):
    data = bytearray(body)
    for row in placements:
        off = row["offset"]
        require(data[off:off + 4] == bytes(4), "zero placeholder")
        struct.pack_into("<i", data, off, row["destination"] + row["addend"] - TARGET - off)
    return bytes(data)


def register():
    import re
    rel = HERE.relative_to(ROOT).as_posix()
    index_path = ROOT / "research/byte-windows.json"
    index = json.loads(index_path.read_text())
    doc = json.loads((HERE / "comparison.json").read_text())
    rec = doc["records"][0]
    wid = "node115-retracement-pretty-shared-%x" % TARGET
    row = dict(id=wid, label="TrailingStopOrderAction retracement (pretty JSON, shared px variant writer) (0x%x)" % TARGET,
               component="action-wire", target="node115", start=rec["start"], end=rec["end"],
               target_body_sha256=rec["target_body_sha256"],
               source=dict(path=rel + "/unlinked.bin", encoding="binary", offset=0, length=SIZE,
                           body_sha256=rec["source_body_sha256"]),
               source_kind="first-party clean-room rebuild",
               boundary_basis="Complete #115 .text FDE, tag 89 retracement field path and Rust STT_FUNC",
               evidence=rel + "/comparison.json",
               relocations=dict(path=rel + "/comparison.json", pointer=["records", 0, "relocations"]))
    shard = [s for s in index["shards"] if re.fullmatch(r"fp-action-wire(-\d+)?\.json", s.rsplit("/", 1)[1])][-1]
    for s in index["shards"]:
        data = json.loads((ROOT / s).read_text())
        kept = [w for w in data["windows"] if w["id"] != wid]
        for w in kept:
            require(not (w.get("target") == "node115" and w["start"] < row["end"] and row["start"] < w["end"]),
                    "overlap with " + w["id"])
        if len(kept) != len(data["windows"]) or s == shard:
            data["windows"] = kept + ([row] if s == shard else [])
            (ROOT / s).write_text(json.dumps(data, separators=(",", ":"), ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8")
    for name in ("unlinked.bin", "comparison.json"):
        index["evidence_sha256"][rel + "/" + name] = R.digest((HERE / name).read_bytes())
    (index_path).write_text(json.dumps(index, separators=(",", ":"), ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8")
    print("registered", wid, "in", shard)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("--build", action="store_true")
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    parser.add_argument("--control", action="store_true", help="build the RE-005-i3912-retracement-json probe instead")
    args = parser.parse_args()
    print("RE-005 #3912 node #115", R.SHA)
    if args.control:
        build(args.directory, probe=HERE.parent / "RE-005-i3912-retracement-json/probe.rs")
        fs = {}
        for path in sorted((args.directory / R.TRIPLE / "release/deps").glob("probe-*.o")):
            if path.read_bytes()[:4] == b"\x7fELF":
                fs.update({n: b for n, b, _ in R.read_object(path)[0] if "probe..Retracement" in n})
        sizes = sorted(len(b) for b in fs.values())
        print("control: without extra px callers the Retracement writers are", sizes)
        require(SIZE not in sizes, "control unexpectedly gives 999")
        return
    im = R.Image(R.NODE.read_bytes())
    if args.build:
        build(args.directory)
    name, fs = extract(args.directory)
    callers(im)
    obj, body, fields = fs[name]
    target = im.body(TARGET)
    require(im.ends[TARGET] - TARGET == SIZE == len(body), "extent")
    masks = [u for u, _ in fields]
    raw = masked_compare(body, target, masks)
    require(raw["relocation_qualified"], "masked comparison")
    placements = place(im, name, fs)
    linked = link(body, placements)
    require(linked == target, "linked body")
    for i, row in enumerate(placements):
        moved = placements.copy()
        moved[i] = dict(row, destination=row["destination"] + 8)
        require(link(body, moved) != target, "moved destination")
    require(not masked_compare(bytes([body[0] ^ 1]) + body[1:], target, masks)["relocation_qualified"], "flipped opcode")
    print(hex(TARGET), "size", SIZE, "raw-equal", raw["raw_equal_bytes"], "fields", len(placements),
          "linked equal", linked == target)
    print("destinations", sorted({hex(p["destination"]) for p in placements}))
    SPOT.unwind(im, obj, name, TARGET)
    record = dict(start=TARGET, end=TARGET + SIZE, source_offset=0, symbol=R.short(name), comparison=raw,
                  source_body_sha256=R.digest(body), target_body_sha256=R.digest(target),
                  placed_sha256=R.digest(linked), placements=placements, relocations=masks)
    doc = dict(target_sha256=R.SHA, callers=PATHS, records=[record])
    files = {"comparison.json": (json.dumps(doc, separators=(",", ":"), default=str, sort_keys=True) + "\n").encode(),
             "unlinked.bin": body, "bodies.bin": linked}
    for file, data in files.items():
        if args.write:
            (HERE / file).write_bytes(data)
        require((HERE / file).read_bytes() == data, file)
        print(file, R.digest(data))
    if args.register:
        register()


if __name__ == "__main__":
    main()

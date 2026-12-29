"""Build the L1Map serializer crate and compare its 228-byte L1Map::serialize with node #115.

Run from the repository root:
  python3 research/work-items/RE-001-node115-l1map-serialize-s208/compare.py DIR --build
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile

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
SIZE = 228
REGISTERED = 0x2d56200
COPIES = [0x2d56200, 0x2d56920, 0x2d57710, 0x2d57e20, 0x3c6e340, 0x3c6e6d0,
          0x3c6ea60, 0x3c6eed0, 0x4da9300, 0x4da93f0, 0x4da9da0, 0x4da9e90]
CALLER = (0x23f9980, 0x23f9c57, 0x23f9c2f)
NEEDLE = "l1map_ser..L1Map$LT$K$C$V$GT$$u20$as$u20$serde_core..ser..Serialize$GT$9serialize"


def build(out, control=False):
    require(not out.exists(), "use a fresh build directory")
    crate = HERE / "crate"
    tmp = None
    if control:
        base = ROOT / "work" / "l1map-s208"
        base.mkdir(parents=True, exist_ok=True)
        tmp = tempfile.TemporaryDirectory(dir=base)
        crate = Path(tmp.name) / "crate"
        shutil.copytree(HERE / "crate", crate)
        lib = crate / "l/src/lib.rs"
        lib.write_text(lib.read_text(encoding="utf-8").replace("    \x23[inline]\n", ""), encoding="utf-8")
    env = dict(os.environ, CARGO_INCREMENTAL="0", RUSTFLAGS="-C save-temps",
               CARGO_TARGET_DIR=str(out.resolve()), CARGO_PROFILE_RELEASE_CODEGEN_UNITS="16")
    try:
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked"],
                       cwd=crate, env=env, check=True)
    finally:
        if tmp:
            tmp.cleanup()


def extract(out):
    found = []
    for path in sorted((out / "release/deps").glob("l1map_ser_bin-*.o")):
        if path.read_bytes()[:4] == b"\x7fELF":
            found += [(path, n, b, f) for n, b, f in R.read_object(path)[0] if NEEDLE in n]
    return found


def instructions(im, start):
    import capstone
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    return list(cs.disasm(im.body(start), start))


def caller(im):
    start, site, key = CALLER
    ins = {i.address: i for i in instructions(im, start)}
    require(ins[site].mnemonic == "call" and int(ins[site].op_str, 16) == REGISTERED, "caller")
    lea = ins[key]
    require(lea.mnemonic == "lea" and "rip" in lea.op_str and ins[key + 7].op_str == "edx, 1", "key")
    k = im.at(im.operand(key, 3), 1)
    print("caller", hex(start), "writes key", k.decode(), "at", hex(key), "then calls", hex(REGISTERED), "at", hex(site))
    return k.decode()


def link(start, body, placements):
    data = bytearray(body)
    for row in placements:
        off = row["offset"]
        require(data[off:off + 4] == bytes(4), "zero placeholder")
        struct.pack_into("<i", data, off, row["destination"] + row["addend"] - start - off)
    return bytes(data)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("--build", action="store_true")
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    parser.add_argument("--control", action="store_true", help="build without the two inline hints")
    args = parser.parse_args()
    print("RE-001 node #115", R.SHA)
    if args.build:
        build(args.directory, args.control)
    found = extract(args.directory)
    sizes = sorted({len(b) for _, _, b, _ in found})
    print("L1Map::serialize instances", sizes)
    if args.control:
        require(SIZE not in sizes, "control unexpectedly gives 228")
        print("control: without the inline hints no 228-byte body")
        return
    require(len(found) == 1 and sizes == [SIZE], "one 228-byte instance")
    obj, name, body, fields = found[0]
    masks = [f for f, _ in fields]
    require([(f["kind"], f["addend"], w) for f, w in fields] ==
            [(R.PLT32, -4, ("symbol", w[1])) for _, w in fields] and len(fields) == 1, "one PLT32 call field")
    callee = fields[0][1][1]
    require("Serializer11collect_map" in callee, "callee is Serializer::collect_map")
    print("compiled callee", R.short(callee))
    im = R.Image(R.NODE.read_bytes())
    key = caller(im)
    copies, destinations = [], set()
    for start in COPIES:
        target = im.body(start)
        require(im.ends[start] - start == SIZE, "extent")
        raw = masked_compare(body, target, masks)
        require(raw["relocation_qualified"], "masked comparison %x" % start)
        dest = im.operand(start, masks[0]["offset"])
        require(dest in im.ends, "callee is an FDE start")
        destinations.add(dest)
        copies.append(dict(start=start, end=start + SIZE, raw_equal_bytes=raw["raw_equal_bytes"], call_destination=dest,
                           target_body_sha256=R.digest(target)))
        print(hex(start), "raw-equal", raw["raw_equal_bytes"], "of", SIZE, "call ->", hex(dest))
    require(len(destinations) == len(COPIES), "each copy calls its own collect_map")
    target = im.body(REGISTERED)
    raw = masked_compare(body, target, masks)
    placements = [dict(masks[0], destination=im.operand(REGISTERED, masks[0]["offset"]))]
    linked = link(REGISTERED, body, placements)
    require(linked == target, "placed body")
    require(link(REGISTERED, body, [dict(placements[0], destination=placements[0]["destination"] + 8)]) != target, "moved")
    require(not masked_compare(bytes([body[0] ^ 1]) + body[1:], target, masks)["relocation_qualified"], "flipped opcode")
    print(hex(REGISTERED), "placed body equals #115:", linked == target)
    SPOT.unwind(im, obj, name, REGISTERED)
    record = dict(start=REGISTERED, end=REGISTERED + SIZE, source_offset=0, symbol=R.short(name), comparison=raw,
                  source_body_sha256=R.digest(body), target_body_sha256=R.digest(target), placed_sha256=R.digest(linked),
                  placements=placements, relocations=masks, field_key=key, compiled_callee=R.short(callee))
    doc = dict(target_sha256=R.SHA, records=[record], copies_not_registered=copies)
    files = {"comparison.json": (json.dumps(doc, separators=(",", ":")) + "\n").encode(),
             "unlinked.bin": body, "bodies.bin": linked}
    for file, data in files.items():
        if args.write:
            (HERE / file).write_bytes(data)
        require((HERE / file).read_bytes() == data, file)
        print(file, R.digest(data))
    if args.register:
        register(doc)


def register(doc):
    rel = HERE.relative_to(ROOT).as_posix()
    index_path = ROOT / "research/byte-windows.json"
    index = json.loads(index_path.read_text(encoding="utf-8"))
    rec = doc["records"][0]
    wid = "node115-l1map-serialize-s208-%x" % rec["start"]
    row = dict(id=wid, label="L1Map<K, V>::serialize to rmp_serde, 208-byte (K, V) pairs, field u (0x%x)" % rec["start"],
               component="foundation", target="node115", start=rec["start"], end=rec["end"],
               target_body_sha256=rec["target_body_sha256"],
               source=dict(path=rel + "/unlinked.bin", encoding="binary", offset=0, length=SIZE,
                           body_sha256=rec["source_body_sha256"]),
               source_kind="first-party clean-room rebuild",
               boundary_basis="Complete #115 .text FDE and post-ThinLTO STT_FUNC of equal length",
               evidence=rel + "/comparison.json",
               relocations=dict(path=rel + "/comparison.json", pointer=["records", 0, "relocations"]))
    shard = [s for s in index["shards"] if re.fullmatch(r"fp-foundation(-\d+)?\.json", s.rsplit("/", 1)[1])][-1]
    for s in index["shards"]:
        data = json.loads((ROOT / s).read_text(encoding="utf-8"))
        kept = [w for w in data["windows"] if w["id"] != wid]
        for w in kept:
            require(not (w.get("target") == "node115" and w["start"] < row["end"] and row["start"] < w["end"]),
                    "overlap with " + w["id"])
        if len(kept) != len(data["windows"]) or s == shard:
            data["windows"] = kept + ([row] if s == shard else [])
            (ROOT / s).write_text(json.dumps(data, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")
    for name in ("unlinked.bin", "comparison.json"):
        index["evidence_sha256"][rel + "/" + name] = R.digest((HERE / name).read_bytes())
    index_path.write_text(json.dumps(index, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")
    print("registered", wid, "in", shard)


if __name__ == "__main__":
    main()

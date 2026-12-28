"""Compare RateBuckets::charge of node 115 (0x59db3a0, 852 bytes) with two fresh probe links.

Usage, from the repository root:
  python3 rebuild.py                 replay records.json against the node and run the controls
  python3 rebuild.py A B [--write] [--register]
where A and B are two output directories of build.sh (each holds release/rate-charge)."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location("lock_drop", HERE.parent / "RE-012-i3911-lock-drop/compare_drop.py")
cd = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cd)
require, elf = cd.require, cd.elf
sha = lambda b: hashlib.sha256(b).hexdigest()  # noqa: E731

START, SIZE, SYMBOL = 0x59db3a0, 852, "RateBuckets6charge"
LABEL = "net_utils RateBuckets<IpAddr>::charge, per-key rate accounting"
ROLES = {  # node referent: substring of the compiled symbol it must bind to
    0x4ef76e0: "hashbrown11rustc_entry", 0x4ef7fb0: "HashMap$LT$K$C$V$C$S$C$A$GT$6insert",
    0x4ef8bb0: "HashMap$LT$K$C$V$C$S$C$A$GT$6insert", 0x4e395b0: "Display$GT$3fmt",
    0x582a220: "limited_display..LimitedDisplay", 0x14c2c50: "BucketGuard22last_bucket_start_time",
    0x150b310: "report3log", 0x4e3ecc0: "Output5write",
}
DATA = {  # node referent: bytes that must be equal in the node and the probe
    0x451210: 8, 0x450170: 16,  # u64 to f64 conversion constants
    0x443c67: 43,  # template "Last load of FileModTimeTracker failed: {}"
    0x43b857: 2,  # template "{}"
}
LOCATION = 0x64b0c18  # panic::Location passed to the logger; contents recorded, not required equal


def location(image, va):
    words = struct.unpack("<QQII", image.read(va, 24))
    return dict(file_len=words[1], line=words[2], column=words[3])


def compare(native, link, known):
    name, va, code, rel = link.function(SYMBOL)
    require(len(code) == SIZE, "size")
    target = native.read(START, SIZE)
    nf, bf = native.frame(START), link.frame(va)
    require(nf["range"] == bf["range"] == SIZE, "function extent")
    require(nf["lsda"] is None and bf["lsda"] is None, "no LSDA")
    require(nf["cfi"] == bf["cfi"], "CFI")
    score = elf.bp.compare(code, target, rel)
    require(score["relocation_qualified"], "bytes outside relocation fields")
    edges = []
    for r in rel:
        slot, dest = native.edge(START, r)
        place, compiled = link.edge(va, r)
        symbol = link.names.get(compiled, "") if isinstance(compiled, int) else compiled
        if dest in ROLES:
            require(ROLES[dest] in symbol, (hex(dest), symbol))
        elif dest in DATA:
            require(native.read(dest, DATA[dest]) == link.read(compiled, DATA[dest]), ("data", hex(dest)))
        elif dest == LOCATION:
            pass
        else:
            raise ValueError(("unexpected referent", r, hex(dest)))
        require(known.setdefault(dest, compiled) == compiled, "shared destination")
        edges.append(dict(**r, target_operand=slot, target=dest, source_operand=place, source=compiled,
                          source_symbol=symbol))
    return dict(start=START, end=START + SIZE, source_va=va, source_size=SIZE, symbol=name,
                target_body_sha256=sha(target), source_body_sha256=sha(code), target_bytes=target.hex(),
                source_bytes=code.hex(), relocations=rel, bindings=edges, target_fde=nf, source_fde=bf,
                comparison=score, location=dict(target=location(native, LOCATION),
                                                source=location(link, known[LOCATION])))


def run(native, directory):
    link, known = cd.Image(directory / "release" / "rate-charge"), {}
    rec = compare(native, link, known)
    require(len(known) == len(set(map(str, known.values()))), "referent bijection")
    rec.update(source_offset=0, function="charge", component="transport")
    return dict(target_sha256=elf.SHA256, records=[rec])


def accepts(rec, data):
    code = bytes.fromhex(rec["source_bytes"])
    if len(data) != len(code) or not elf.bp.compare(code, data, rec["relocations"])["relocation_qualified"]:
        return False
    return all(rec["start"] + e["offset"] + 4 + struct.unpack_from("<i", data, e["offset"])[0] == e["target_operand"]
               for e in rec["bindings"])


def controls(rec):
    target = bytes.fromhex(rec["target_bytes"])
    require(accepts(rec, target), "original")
    for i in range(len(target)):
        require(not accepts(rec, target[:i] + bytes([target[i] ^ 1]) + target[i + 1:]), i)
    for bad in (target[1:], target + bytes(1), target[1:] + target[:1]):
        require(not accepts(rec, bad), "extent control")
    return bytes.fromhex(rec["source_bytes"])


def register(doc):
    spec = importlib.util.spec_from_file_location(
        "forwarders", HERE.parent / "RE-012-node115-channel-forwarder-workers/rebuild.py")
    reg = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reg)
    reg.PACKET = reg.LINK.PACKET = HERE
    reg.LINK.REL = HERE.relative_to(ROOT).as_posix()
    reg.LINK.ID = "transport-rate-charge"
    reg.SHARD = ROOT / "research/byte-windows/fp-transport.json"
    pretty = reg.SHARD.read_text(encoding="utf-8").startswith("{" + chr(10) + "  \"schema_version\"")
    reg.LINK.FUNCTIONS = {"charge": (START, LABEL)}
    reg.register(doc)
    if pretty:
        reg.SHARD.write_text(json.dumps(json.loads(reg.SHARD.read_text(encoding="utf-8")), indent=2) + chr(10), encoding="utf-8")


def report(doc):
    for rec in doc["records"]:
        c = rec["comparison"]
        print(hex(rec["start"]), c["bytes"], "raw", c["raw_equal_bytes"], "fields", len(rec["bindings"]),
              "outside", c["equal_non_relocation_bytes"], "/", c["non_relocation_bytes"], "CFI equal, no LSDA")
        print("Location target", rec["location"]["target"], "probe", rec["location"]["source"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("first", type=Path, nargs="?")
    parser.add_argument("second", type=Path, nargs="?")
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    native = cd.Image(elf.NODE, True)
    if args.first is None:
        doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
        rec, = doc["records"]
        require(native.read(rec["start"], rec["source_size"]).hex() == rec["target_bytes"], "node bytes")
        require(controls(rec) == (HERE / "rebuilt.bin").read_bytes(), "rebuilt.bin")
        print("replay", HERE.name)
        report(doc)
        print("single-bit, short, long and shifted copies rejected")
        return
    first, second = (p / "release" / "rate-charge" for p in (args.first, args.second))
    require(not first.samefile(second), "distinct builds")
    doc = run(native, args.first)
    require(doc == run(native, args.second), "build drift")
    body = controls(doc["records"][0])
    for name, raw in [("records.json", (json.dumps(doc, indent=2) + chr(10)).encode()), ("rebuilt.bin", body)]:
        if args.write:
            (HERE / name).write_bytes(raw)
        require((HERE / name).read_bytes() == raw, name)
    report(doc)
    if args.register:
        register(doc)


main()

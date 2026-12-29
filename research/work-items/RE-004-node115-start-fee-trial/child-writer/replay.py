"""Same-object comparison of both branches of the fee trial child lookup."""
import json
from pathlib import Path
import shutil
import struct
import sys
import tempfile

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "child-lookup"
sys.path.insert(0, str(BASE))
import verify as v

require = v.require
HASH, WRITE = 0x4717440, 0x45927a0


def build(fixed):
    with tempfile.TemporaryDirectory(dir=v.ROOT / "work") as tmp:
        root = Path(tmp)
        for name in ["Cargo.toml", "Cargo.lock", "lookup.rs"]:
            shutil.copy(BASE / name, root)
        manifest = root / "Cargo.toml"
        manifest.write_text(manifest.read_text(encoding="utf-8").replace("../../../../src", str(v.ROOT / "src")), encoding="utf-8")
        path = root / "lookup.rs"
        extra = (HERE / "other.rs").read_text(encoding="utf-8") if fixed else ""
        keep = "other" if fixed else "std::hash::DefaultHasher::write"
        path.write_text(path.read_text(encoding="utf-8").replace(
            "fn main() {", "fn main() {\n    std::hint::black_box(" + keep + " as *const ());") + extra, encoding="utf-8")
        v.HERE = root
        try:
            return v.build()
        finally:
            v.HERE = BASE


def compare(obj, f, fixed):
    get, search = v.measure(obj, f)
    section = get["fields"][0]["symbol"]
    require(get["fields"][0]["va"] == hex(HASH), "get edge")
    rows = []
    for va, size in [(HASH, 363), (WRITE, 471)]:
        frame = f.get(va)
        require(frame["size"] == size, "extent")
        (symbol, raw, _, cie, code, lsda), = [
            row for row in v.u.object_frames(obj, {size}) if ".text." + row[0] == section]
        require(v.u.compare(frame, f.read, cie, code, lsda) == 0, "padding")
        target = f.read(va, size)
        placed = bytearray(raw)
        fields = []
        if va == HASH:
            (i, kind, callee, a), = obj.relocations(section)
            require((i, kind, a, raw[i-1:i+4]) == (117, 4, -4, b"\xe8" + bytes(4)), "call")
            require("5write" in callee, "writer")
            struct.pack_into("<i", placed, i, WRITE - va - i + a)
            require(placed == target, "hash placement")
            fields.append([i, kind, a, callee, hex(WRITE)])
            section = callee
        else:
            require(".rela" + section not in obj.data, "unexpected writer relocation")
        diff = [i for i in range(size) if placed[i] != target[i]]
        require(diff == ([] if fixed or va == HASH else [35]), "difference offsets")
        if fixed:
            for i in range(size):
                placed[i] ^= 1
                require(placed != target, "corruption")
                placed[i] ^= 1
        rows.append(dict(va=hex(va), fde=hex(frame["fde"]), size=size, symbol=symbol,
                         raw_equal=sum(x == y for x, y in zip(raw, target)), fields=fields,
                         placed_diff=diff, source=raw.hex(), target=target.hex(),
                         cie=cie.hex(), cfi=code.hex(), lsda=lsda,
                         source_sha256=v.d.digest(raw), target_sha256=v.d.digest(target)))
    return [get, search] + rows


def main():
    f = v.u.Frames(v.d.read_target(v.d.NODE.read_bytes()))
    print("RE-004 #3913", v.d.SHA)
    old = v.build()
    previous = v.measure(old, f)[0]["fields"][0]["symbol"]
    require(len(old.data[previous]) == 388, "baseline")
    print("previous extent", len(old.data[previous]), "target", f.get(HASH)["size"])
    control = compare(build(False), f, False)[-1]
    print("unrestricted writer", json.dumps(control, sort_keys=True))
    rows = compare(build(True), f, True)
    require(rows == compare(build(True), f, True), "repeat")
    for row in rows:
        print(json.dumps(row, sort_keys=True))
    print("two builds, 1339 placed bytes, 1339 byte mutations rejected")


if __name__ == "__main__":
    main()

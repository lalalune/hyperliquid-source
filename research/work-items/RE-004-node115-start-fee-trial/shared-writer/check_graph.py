"""RE-004 #3913. Close the hash and writer edges in the two-layout build."""
import json
from pathlib import Path
import shutil
import struct
import importlib.util
import tempfile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("callers", HERE.parent / "map-callers/replay.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

v, d, require = m.v, m.d, m.require
WRITE = m.r.w.WRITE


def build(retain):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        root = Path(tmp)
        old = m.r.w.BASE
        for item in ("Cargo.toml", "Cargo.lock"):
            shutil.copy(old / item, root)
        key = (HERE / "key.rs").read_text()
        lookup = (old / "lookup.rs").read_text().replace("#[inline]", "#[inline(always)]")
        if retain:
            lookup = lookup.replace("fn main() {", """fn main() {
    std::hint::black_box(IndexMap::<OtherKey, Account>::get_index_of::<OtherKey> as *const ());""")
        (root / "lookup.rs").write_text(lookup.replace("#[cfg(test)]", key + "\n#[cfg(test)]"))
        m.r.w.BASE = root
        try:
            return m.build(16)
        finally:
            m.r.w.BASE = old


def graph(f, retain):
    objects = build(retain)
    rows, raw = m.compare(objects, f)
    text = m.sections(objects)
    name = rows[0]["fields"][0]["symbol"]
    obj, body = text[name]
    require(body.hex() == raw, "hash section")
    if not retain:
        print("single-map control", len(body), raw)
        require(len(body) == 355, "unexpected control")
        return
    for va, size in [(m.HASH, 363), (WRITE, 471)]:
        obj, body = text[name]
        frame = f.get(va)
        require(len(body) == frame["size"] == size, "extent")
        (_, _, _, cie, cfi, lsda), = [row for row in v.u.object_frames(obj, {size})
                                      if row[0] == name]
        pad = v.u.compare(frame, f.read, cie, cfi, lsda)
        target = f.read(va, size)
        placed = bytearray(body)
        fields = []
        if va == m.HASH:
            (i, kind, symbol, a), = obj.relocations(".text." + name)
            require((i, kind, a) == (117, 4, -4) and "5write" in symbol and
                    body[i-1:i+4] == b"\xe8" + bytes(4), "writer call")
            fields.append(dict(offset=i, width=4, kind=kind, symbol=symbol,
                               addend=a, va=hex(WRITE)))
            users = []
            for key, (unit, code) in text.items():
                if unit is not obj:
                    continue
                table = unit.data.get(".rela.text." + key, b"")
                for pos, info, add in struct.iter_unpack("<QQq", table):
                    if unit.symbols[info >> 32][0] == symbol:
                        require((info & 0xffffffff, add) == (4, -4), "shared edge")
                        users.append((key, pos, code[pos-18:pos+4].hex()))
            require(any("12get_index_of" in k and b.startswith("4889e0ba08000000")
                        for k, _, b in users), "eight-byte writer user")
            print("writer users", sorted(users))
            struct.pack_into("<i", placed, i, WRITE - va - i + a)
        else:
            require(".rela.text." + name not in obj.data, "writer relocation")
        require(placed == target, "placement")
        for i in range(size):
            placed[i] ^= 1
            require(placed != target, "corruption")
            placed[i] ^= 1
        rows.append(dict(va=hex(va), symbol=name, source=body.hex(), target=target.hex(),
                         fields=fields, comparison=d.compare(body, target, fields),
                         cie=cie.hex(), cfi=cfi.hex(), padding=pad, flips=size))
        if fields:
            name = symbol.removeprefix(".text.")
    return rows


if __name__ == "__main__":
    f = v.u.Frames(d.read_target(d.NODE.read_bytes()))
    print("RE-004 #3913", d.SHA)
    first = graph(f, True)
    require(first == graph(f, True), "repeat")
    print(json.dumps(first, sort_keys=True))
    for row in first:
        print(row["va"], row["comparison"]["raw_equal_bytes"], row["flips"], row["padding"])
    graph(f, False)

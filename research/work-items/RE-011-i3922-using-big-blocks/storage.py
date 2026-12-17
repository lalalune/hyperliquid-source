"""Trace and compare the content decoder and both storage-key alternatives."""
import struct
import sys
from pathlib import Path

from verify import direct, digest, readers, require, unwind

PARENT = 0x2666d20
ROOTS = {
    0x1d6ca70: "<&mut Deserializer<StrRead> as Deserializer>::__deserialize_content_v1::<ContentVisitor>",
    0x21cf920: "<ContentRefDeserializer<Error> as Deserializer>::deserialize_any::<<FixedBytes<_> as Deserialize>::FixedVisitor<32: usize>>",
    0x21cfe10: "<ContentRefDeserializer<Error> as Deserializer>::deserialize_any::<HrVisitor<256: usize, 4: usize>>",
}
# Follow direct calls from the content reader and Expected methods in the value readers.
CHILDREN = {
    0x1d6ca70: (0x21e1710, 0x1d77cf0, 0x1d76380, 0x21e10b0, 0x1d77b70),
    0x21cf920: (0x26a15f0, 0x5c4ef80),
    0x21cfe10: (0x29b04d0,),
}


def extract(directory, image):
    models = {}
    files = directory / "objects"
    for m in readers.Objects(files).functions():
        models.setdefault(m["role"], []).append(m)
    queue = dict(ROOTS)
    selected = {}
    while queue:
        a, role = queue.popitem()
        code = image.read(a, image.fdes[a]-a, ".text")
        m, = [m for m in models[role] if len(m["body"]) == len(code)*2]
        for f in m["fields"]:
            require(f["kind"] in (2, 4, 9) and f["addend"] == -4 and "unread" not in f, "relocation")
            if "location" in f and f["location"][0] == "/src/src/node-runtime/vendor/serde-1.0.229/src/private/de.rs":
                f["location"][0] = "serde/src/private/de.rs"
        edges = readers.match(m, code, a, image)
        require(edges is not None, f"{a:#x} body or references")
        for child in CHILDREN.get(a, ()):
            name, = {name for name, va in edges if va == child}
            queue[child] = name
        selected[a] = m, edges
    # Bind the object frame to the same bytes and exact relocation places.
    index = {bytes.fromhex(m["body"]): a for a, (m, edges) in selected.items()}
    require(len(index) == len(selected) == 11, "distinct compiled bodies")
    sizes = {len(b) for b in index}
    frames = {}
    for path in files.glob("*.o"):
        obj = unwind.Object(path.read_bytes())
        for names, sec, offset, size in obj.functions():
            if size not in sizes:
                continue
            body, fields = obj.body(sec, offset, size)
            if body not in index:
                continue
            a = index[body]
            require(fields == tuple((f["offset"], 4) for f in selected[a][0]["fields"]), "mask")
            frame = obj.frame(sec, offset)
            require(frame and frames.setdefault(a, frame) == frame, "object FDE")
    require(frames.keys() == selected.keys(), "missing frames")
    role = "<JsonStorageKey as Deserialize>::deserialize::<&mut Deserializer<StrRead>>"
    parent, = models[role]
    return selected, frames, parent


def check(first, second):
    readers.EARLIER.clear()
    image, target = readers.Image(), unwind.load_target()
    selected, frames, parent = extract(first, image)
    require(first.resolve() != second.resolve() and (selected, frames, parent) == extract(second, image), "build drift")
    print(readers.SHA)
    print("storage visitor calls", *map(hex, direct(image, 0x1f4f020, PARENT, 2)))
    calls = [direct(image, PARENT, d, 1)[0] for d in ROOTS]
    require(calls == [0x2666d2d, 0x2666d7b, 0x2666df9], "variant call order")
    print("parent calls", *map(hex, calls))
    candidate = bytes.fromhex(parent["body"])
    original = image.read(PARENT, image.fdes[PARENT]-PARENT, ".text")
    require((len(candidate), len(original)) == (290, 418), "parent mismatch")
    require(not readers.maps.same(parent, original), "parent falsely matched")
    require([f["offset"] for f in parent["fields"] if f.get("role") == "drop_in_place::<Error>"]
            == [116, 148], "error drop calls")
    error_calls = direct(image, PARENT, 0x26ae520, 2)
    require(error_calls == [0x2666ddc, 0x2666e4e], "tag-one cleanup")
    print("unmatched parent", len(candidate), digest(candidate), len(original), digest(original))
    print("error drops", 116, 148, *map(hex, error_calls))
    total = raw = fields = sites = 0
    for a, (m, edges) in sorted(selected.items()):
        body = bytes.fromhex(m["body"])
        have, want = frames[a], target.frame(a)
        code = target.body(a, want["range"])
        require(not unwind.differences(have, want) and have["sites"] == want["sites"]
                and have["filters"] == want["filters"], f"{a:#x} unwind")
        require(unwind.differences(dict(have, range=len(code)-1), want) == ["range"], "short frame")
        require(readers.maps.same(m, code) and not readers.maps.same(m, code[:-1]), "size")
        require(not readers.maps.same(m, bytes([code[0]^1])+code[1:]), "opcode")
        equal = sum(x == y for x, y in zip(body, code))
        print(hex(a), len(body), equal, digest(body), digest(code), m["role"])
        print("frame", hex(want["fde"]), hex(want["lsda_va"] or 0), want["sites"])
        print("offsets", [f["offset"] for f in m["fields"]])
        print("edges", *[hex(t) for _, t in edges])
        for f in m["fields"]:
            p = f["offset"]
            at = a+p+4+struct.unpack_from("<i", code, p)[0]
            if "table" in f or "words" in f:
                key = "table" if "table" in f else "words"
                print(key, hex(at), f[key])
                bad = bytearray(code)
                struct.pack_into("<i", bad, p, at + 4 - (a+p+4))
                require(readers.maps.same(m, bad) and readers.match(m, bad, a, image) is None, "shifted data")
            if "location" in f:
                file, line, col = f["location"]
                print("location", hex(at), file, line, col)
                require(not readers.located([file, line+1, col], at, image), "wrong line")
        total += len(body)
        raw += equal
        fields += len(m["fields"])
        sites += len(want["sites"] or ())
    print("total raw fields outside sites", total, raw, fields, total-4*fields, sites)


if __name__ == "__main__":
    check(*map(Path, sys.argv[1:]))

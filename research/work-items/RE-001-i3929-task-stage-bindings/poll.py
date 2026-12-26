"""Compile an address-taken Future adapter. Neither input ELF nor probe runs."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path.cwd() / "tools"))
from byte_progress import compare
from unwind_compare_115 import Object, load_target, require

HERE = Path(__file__).resolve().parent
VA, DEST, DROP, VT = 0x1715970, 0x16d79c0, 0x1733280, 0x640e108
OUTER = "poll..Forward$u20$as$u20$core..future..future..Future$GT$4poll"
INNER = OUTER.replace("Forward", "PendingBytes")
REFS = {
    DEST: ("node115-i3922-tlssweep-16d79c0", 343, "map..Map$LT$Fut$C$F$GT$"),
    DROP: ("node115-i3929-hse-1733280", 203, "drop_in_place$LT$futures_util..future..future..Map"),
}


def digest(b):
    return sha256(b).hexdigest()


def compiled(control=False):
    with TemporaryDirectory() as tmp:
        path = Path(tmp) / "poll.o"
        subprocess.run(["rustc", "+1.95.0", "--edition=2021", "--crate-type=cdylib",
                        "--emit=obj", "--target=x86_64-unknown-linux-gnu", "-Copt-level=3",
                        "-Ccodegen-units=1", "-Coverflow-checks=yes", "-Crelocation-model=pic",
                        *(["--cfg", "no_inner_table"] if control else []),
                        "poll.rs", "-o", str(path)], cwd=HERE, check=True)
        return path.read_bytes()


def extract(data, control=False):
    obj = Object(data)

    def function(marker):
        row, = [(name, i, off, size) for names, i, off, size in obj.functions()
                for name in names if marker in name]
        return row

    outer, sec, start, size = function(OUTER)
    inner = function(INNER)[0]
    raw, fields = obj.body(sec, start, size)
    require(start == 0 and fields == ((size - 4, 4),), "single field")
    (at, (kind, sym, add)), = obj.relocations(sec).items()
    require((at, kind, obj.symbol(sym), add) == (size - 4, 4, inner, -4), "inner PLT32")
    if control:
        require(raw == bytes.fromhex("488b36e900000000"), "control")
        return raw
    require(raw == bytes.fromhex("e900000000"), "unplaced jump")
    drop = function("drop_in_place$LT$poll..Forward$GT$")[0]
    found = []
    for i, sh in enumerate(obj.sh):
        if sh[1] != 1 or sh[5] != 32:
            continue
        rel = {off: (t, obj.symbol(symbol), a) for off, (t, symbol, a)
               in obj.relocations(i).items()}
        if rel.get(24) in ((1, outer, 0), (1, inner, 0)):
            require(obj.section(i) == struct.pack("<4Q", 0, 40, 8, 0), "probe header")
            if rel[24][1] == outer:
                require(rel == {0: (1, drop, 0), 24: (1, outer, 0)}, "probe table")
            found.append(rel[24][1])
    require(sorted(found) == sorted([outer, inner]), "both poll slots")
    return raw, obj.frame(sec, start), inner, outer


def anchors(image):
    # These witnesses predate this comparison. Neither gets new byte credit.
    index = json.loads(Path("research/byte-windows.json").read_bytes())
    entries = [x for x in index["windows"] if x["id"] in {t[0] for t in REFS.values()}]
    require(len(entries) == 2, "pinned windows")
    for w in sorted(entries, key=lambda x: x["start"]):
        start = w["start"]
        wid, size, marker = REFS[start]
        require(w["id"] == wid and marker in w["label"] and w["target"] == "node115"
                and w["end"] == start + size == image.fdes[start]["end"], "anchor")

        def pinned(path):
            b = Path(path).read_bytes()
            require(digest(b) == index["evidence_sha256"][path], "archive")
            return b

        src = w["source"]
        off = src["offset"]
        body = pinned(src["path"])[off:off + size]
        target = image.body(start, size)
        require(src["length"] == size and digest(body) == src["body_sha256"]
                and digest(target) == w["target_body_sha256"], "anchor bodies")
        _, record, _ = w["relocations"]["pointer"]
        rec = json.loads(pinned(w["evidence"]))["records"][record]
        require(rec["start"] == start and rec["source_body_sha256"] == digest(body), "owner")
        if start == DEST:
            require("Future$GT$4poll17h" in rec["source_symbol"], "poll symbol")
        result = compare(body, target, rec["relocations"])
        require(result["relocation_qualified"], "helper")
        print(wid, size, result["raw_equal_bytes"], result["non_relocation_bytes"])


def check_table(image):
    table = image.secs[".data.rel.ro"]
    off = VT - table["address"]
    require(0 <= off <= table["size"] - 32, "vtable extent")
    words = struct.unpack_from("<4Q", image.data, table["offset"] + off)
    require(words == (0, 40, 8, 0), "target header")
    r = image.secs[".rela.dyn"]
    all_rel = struct.iter_unpack("<QQq", image.data[r["offset"]:r["offset"] + r["size"]])
    local = sorted((s, t, a) for s, t, a in all_rel
                   if VT <= s < VT + 32 or (t == 8 and a == VA))
    require(local == [(VT, 8, DROP), (VT+24, 8, VA)], "unique poll and drop slots")
    print("vtable", hex(VT), hex(DROP), words[1:3], hex(VT+24), hex(VA))


def place(raw, dest):
    # ELF R_X86_64_PLT32 at P = VA + 1. The symbol is resolved locally.
    return raw[:1] + struct.pack("<i", dest - 4 - (VA + 1))


def main():
    image = load_target()
    anchors(image)
    check_table(image)
    a = compiled()
    require(a == compiled(), "repeat compilation")
    raw, frame, inner, outer = extract(a)
    print(outer, "PLT32 +1 addend -4", inner)
    print("no inner table", extract(compiled(True), True).hex())
    linked = place(raw, DEST)
    target = image.body(VA, 5)
    f = image.frame(VA)
    require(image.fdes[VA]["end"] == VA+5 and f["fde"] == 0xcc96dc, "extent")
    require(all(f[key] == frame[key] for key in frame if key != "start"), "CFI")
    require(linked == target, "placed body")
    print("frame", hex(f["fde"]), f["cie"].hex(), f["cfa"].hex(), f["lsda"])
    print("raw", raw.hex(), digest(raw))
    print("placed", linked.hex(), digest(linked), "dest", hex(DEST))
    for pos in range(5):
        bad = bytearray(target)
        bad[pos] ^= 1
        require(bad != linked, "mutation accepted")
    for other in (DROP, DEST + 1):
        require(place(raw, other) != target, "wrong binding accepted")
    print("rejected five single-bit mutations and two wrong targets")
    for name, body in (("poll-raw.bin", raw), ("poll-placed.bin", linked)):
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_bytes(body)
        require((HERE / name).read_bytes() == body, name)


if __name__ == "__main__":
    main()

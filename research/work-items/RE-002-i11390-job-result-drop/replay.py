"""Offline reconstruction of the node #115 Rayon result destructor."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path.cwd() / "tools"))
from unwind_compare_115 import Object, SHA256, load_target, require

HERE = Path(__file__).resolve().parent
SHIM = Path("research/work-items") / "RE-002-i11390-sysroot-dec25-w1/harness/jem_shim.rs"
START, SIZE, PARENT = 0x5641e30, 352, 0x5663a50
FREE, RESUME = 0x64df4a0, 0x63f0a50
FLAGS = ("rustc +1.95.0 --edition=2024 --target=x86_64-unknown-linux-gnu "
         "--crate-type=cdylib -O -Coverflow-checks=yes --emit=obj").split()
PAIR = 0x5644040
FLAGS += ["-Cllvm-args=-inline-threshold=90", "-Cllvm-args=-inline-cold-callsite-threshold=90"]
FREE_FIELDS = (78, 206, 241, 295, 340)
WRITES = {"observed_none": (5, 5), "observed_panic": (13, 7), "observed_triple": (5, 0)}


def digest(b):
    return sha256(b).hexdigest()


def build(source):
    shim = SHIM.read_bytes()
    require(digest(shim) == "b4a57ed778d6fa57398f2b1530db136956a633238fb1a5e30628b3ecd24586c4", "shim")
    with TemporaryDirectory() as tmp:
        d = Path(tmp)
        (d / "app.rs").write_bytes(source.encode())
        (d / "jem_shim.rs").write_bytes(shim)
        subprocess.run([*FLAGS, "app.rs"], cwd=d, check=True)
        obj = Object((d / "app.o").read_bytes())
    (names, sec, off, n), = [f for f in obj.functions()
                             if any("drop_in_place$LT$app..JobResult$LT$app..Payload$GT$" in s for s in f[0])]
    require(off == 0, "section start")
    b, fields = obj.body(sec, off, n)
    rel = [(p, k, obj.symbol(j), add) for p, (k, j, add) in sorted(obj.relocations(sec).items())]
    require(fields == tuple((p, 4) for p, *_ in rel), "relocation widths")
    tags = {}
    for symbols, s, i, length in obj.functions():
        for symbol in symbols:
            if symbol in WRITES:
                code, fields = obj.body(s, i, length)
                require(not fields, "constructor relocations")
                tags[symbol] = code.hex()
            if "drop_in_place$LT$app..Pair$GT$" in symbol:
                pair = (symbol, length)
    return names[0], b, rel, obj.frame(sec, off), tags, pair


def check_tags(tags):
    require(tags.keys() == WRITES.keys(), "constructor set")
    for name, (offset, tag) in WRITES.items():
        code = bytes.fromhex(tags[name])
        op = b"\x48\xbf" if name == "observed_triple" else b"\x48\xb9"
        require(code[offset-2:offset] == op, "movabs")
        require(struct.unpack_from("<Q", code, offset)[0] == (1 << 63) + tag, name)
        require(code[offset+8:offset+11] == (b"\x48\x89\x38" if tag == 0 else b"\x48\x89\x0f"),
                "store first word")


def context(im):
    body = im.body(PARENT, 407)
    require(im.frame(PARENT)["range"] == 407, "caller")
    require(body[14:21] == bytes.fromhex("488b87a0000000"), "closure at +160")
    require(body[62:72] == bytes.fromhex("49bc0000000000000080"), "triple tag")
    require(body[91:95] == bytes.fromhex("4889dfe8"), "old result argument")
    require(PARENT + 99 + struct.unpack_from("<i", body, 95)[0] == START, "drop target")
    require((91, 8, 322, 0) in im.frame(PARENT)["sites"], "unwind path")
    stores = bytes.fromhex("4c89234c897b084c8973104c896b18")
    require(body[99:114] == body[322:337] == stores, "replacement stores")
    require(im.frame(PAIR)["range"] == 362, "pair FDE")
    shard = Path("research/byte-windows/foundation-l1pair-drop-variants.json")
    row, = [w for w in json.loads(shard.read_bytes())["windows"] if w["start"] == PAIR]
    require(row["target_body_sha256"] == digest(im.body(PAIR, 362)), "pair registration")
    require(im.slots[FREE] == "0x635de30", "allocator slot")
    pos = im._offset(".plt", RESUME)
    require(im.data[pos:pos+2] == b"\xff\x25", "resume stub")
    slot = RESUME + 6 + struct.unpack_from("<i", im.data, pos + 2)[0]
    sec = im.secs[".rela.plt"]
    data = im.data[sec["offset"]:sec["offset"] + sec["size"]]
    info, = [v for at, v, add in struct.iter_unpack("<QQq", data) if at == slot and add == 0]
    names = list(im._symtab(".dynsym", ".dynstr"))
    require(info & 0xffffffff == 7 and names[info >> 32][0] == "_Unwind_Resume", "resume PLT")
    return PAIR, slot


def check_frame(frame, target):
    for k in ("range", "cie", "personality", "lsda", "sites", "types", "filters"):
        require(frame[k] == target[k], k)
    require(frame["cfa"] == target["cfa"], "CFA")
    require(frame["sites"] == [(0, 158, 0, 0), (158, 5, 299, 0), (163, 189, 0, 0)], "cleanup")


def place(raw, fields, target, symbol):
    require(len(raw) == len(target) == SIZE, "complete function")
    require("drop_in_place$LT$app..Pair$GT$" in symbol, "pair symbol")
    expected = [(p, 9, "_rjem_sdallocx", -4) for p in FREE_FIELDS]
    expected += [(138, 4, symbol, -4), (348, 4, "_Unwind_Resume", -4)]
    require(list(map(tuple, fields)) == sorted(expected), "binding metadata")
    code = bytearray(raw)
    for pos, _, name, add in fields:
        if pos in FREE_FIELDS:
            dest = FREE
            op = b"\xff\x25" if pos in (206, 295) else b"\xff\x15"
        else:
            dest, op = (PAIR, b"\xe9") if pos == 138 else (RESUME, b"\xe8")
        require(raw[pos-len(op):pos+4] == op + bytes(4), "operand template")
        struct.pack_into("<i", code, pos, dest + add - (START + pos))
    require(code == target, "placed code")
    return bytes(code)


def main():
    im = load_target()
    pair, slot = context(im)
    job = Path("src/net-utils/vendor/rayon-core-1.12.1/src/job.rs")
    require(digest(job.read_bytes()) == "06de0c2add2e303b6383bf11f5f0d75775c1efe6aa7bc16de3992117f1012f09", "JobResult source")
    print("node #115", SHA256, "old result call", hex(PARENT + 94), "resume", hex(slot))
    target = im.body(START, SIZE)
    source = (HERE / "app.rs").read_text(encoding="utf-8")
    name, raw, fields, frame, tags, helper = result = build(source)
    require(build(source) == result, "repeat build")
    check_tags(tags)
    check_frame(frame, im.frame(START))
    linked = place(raw, fields, target, helper[0])
    print("constructor tags", {key: hex((1 << 63) + WRITES[key][1]) for key in sorted(tags)})
    print(hex(START), name, "raw", sum(x == y for x, y in zip(raw, target)),
          "fixed", SIZE-4*len(fields), "placed", len(linked))
    print("pair", hex(pair), "compiled", helper[1], "target", im.frame(pair)["range"], "excluded")
    for p, kind, sym, add in fields:
        print(p, kind, sym, add, linked[p:p+4].hex())
    print("LSDA", frame["sites"])
    line = "    Owned(Vec<u8>, Inner),\n"
    controls = {}
    for key, text, n in (
        ("owned_last", source.replace(line, "").replace("    F(u64),\n", "    F(u64),\n"+line), 359),
        ("smaller_box", source.replace("0x1830", "0x1820"), 352),
        ("shorter_rows", source.replace("u64; 9]>,", "u64; 8]>,"), 344)):
        _, b, rel, f, _, _ = build(text)
        require(len(b) == n, key)
        if n == SIZE:
            check_frame(f, im.frame(START))
            require(rel == fields and [i for i in range(n) if raw[i] != b[i]] == [282], key)
        controls[key] = [n, digest(b)]
        print("rejected", key, n, digest(b))
    rec = dict(target=SHA256, start=START, end=START+SIZE, symbol=name, tags=tags,
               raw=raw.hex(), raw_sha256=digest(raw), placed_sha256=digest(linked),
               relocations=fields, controls=controls, frame=frame, pair=helper)
    text = json.dumps(rec, indent=2, default=bytes.hex) + "\n"
    for f, data in (("placed.bin", linked), ("records.json", text.encode())):
        if sys.argv[1:] == ["--write"]:
            (HERE / f).write_bytes(data)
        require((HERE / f).read_bytes() == data, f)


if __name__ == "__main__":
    main()

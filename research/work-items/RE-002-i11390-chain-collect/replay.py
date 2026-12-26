"""Rebuild and place a 648-byte-row Vec collector. Compile only, never execute."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path.cwd() / "tools"))
from byte_progress import compare
from unwind_compare_115 import Object, SHA256, load_target, require

HERE = Path(__file__).resolve().parent
HARNESS = Path("research/work-items/RE-002-i11390-sysroot-dec25-w1/harness")
SHIM = HARNESS / "jem_shim.rs"
BASE = ("rustc +1.95.0 --target=x86_64-unknown-linux-gnu --edition=2021 "
        "-O -Coverflow-checks=yes").split()
FLAGS = ("--crate-type=cdylib --emit=obj -Crelocation-model=pie -Clto=thin -Csave-temps "
         "--extern jem_shim=libjem_shim.rlib -Cllvm-args=-inline-threshold=225 "
         "-Cllvm-args=-inline-cold-callsite-threshold=45").split()
COMMANDS = {
    "shim": BASE + ["--crate-type=rlib", "jem_shim.rs"],
    "model": BASE + FLAGS + ["-Ccodegen-units=1", "-Cllvm-args=-disable-constant-hoisting", "gather.rs"],
    "control": BASE + FLAGS + ["-Ccodegen-units=1", "gather.rs"],
    "native": BASE + FLAGS + ["-Ccodegen-units=4", "--cfg", "native", "gather.rs"],
}
START, SIZE, RESUME = 0x236c710, 789, 0x63f0a50
GOT = {0x64df498: 0x141e264, 0x64df480: 0x6355830,
       0x64df4c0: 0x1680cab, 0x64df4a0: 0x635de30}
# Role, address, extent, registry shard of each independent direct helper.
HELPERS = [
    ("4fold17h", 0x2b7ee50, 526, "dep-sysroot-11390-dec25-w1"),
    ("21do_reserve_and_handle", 0x231e050, 142, "dep-rust-alloc-01"),
    ("gather..Inputs$u20$as", 0x2307f50, 249, "dep-rust-core-02"),
    ("drop_in_place$LT$alloc..vec..Vec$LT$gather..Row", 0x23000a0, 101, "foundation-p03"),
    ("9drop_rows17h", 0x2776f90, 252, "foundation-paired-row-guards"),
    ("10finish_one17h", 0x2826700, 68, "foundation-iterator-tag-loops"),
]
SITES = [(106, 10, 551, 0), (427, 15, 532, 0), (477, 21, 513, 0),
         (516, 8, 526, 1), (524, 77, 0, 0), (601, 5, 737, 1),
         (664, 5, 704, 1), (669, 100, 0, 0), (769, 8, 783, 1)]


def digest(data):
    return sha256(data).hexdigest()


def fields_for(obj, section):
    return [dict(offset=p, kind=k, symbol=obj.symbol(s), addend=a, width=4)
            for p, (k, s, a) in sorted(obj.relocations(section).items())]


def build(mode):
    matches, getters = [], []
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "jem_shim.rs").write_bytes(SHIM.read_bytes())
        (root / "gather.rs").write_bytes((HERE / "gather.rs").read_bytes())
        for step in ("shim", mode):
            subprocess.run(COMMANDS[step], cwd=root, check=True)
        for file in sorted(root.glob("gather.*.o")):
            obj = Object(file.read_bytes())
            for names, sec, off, size in obj.functions():
                if "vec_len" in names:
                    getters.append(obj.body(sec, off, size)[0])
                for name in names:
                    if mode == "native":
                        if "SpecFromIterNested" not in name:
                            continue
                    elif name != "gather":
                        continue
                    require(off == 0, "standalone section")
                    raw, spans = obj.body(sec, off, size)
                    fields = fields_for(obj, sec)
                    require(spans == tuple((r["offset"], 4) for r in fields), "RELA spans")
                    matches.append((name, raw, fields, obj.frame(sec, off)))
    if mode == "native":
        require(getters == [bytes.fromhex("488b4710c3")], "Vec length at +16")
    compiled, = matches
    return compiled


def context(image):
    require(image.fdes[0x29add80]["end"] == 0x29add80 + 2012, "caller FDE")
    pc = 0x29ae383
    require(image.body(pc - 8, 13) == bytes.fromhex("488db424d8010000e8") +
            struct.pack("<i", START-pc-5), "caller with RSI = RSP + 0x1d8")
    for _, addr, size, shard in HELPERS:
        doc = json.loads((Path("research/byte-windows") / (shard + ".json")).read_bytes())
        row, = [r for r in doc["windows"] if r["target"] == "node115" and r["start"] == addr]
        require(row["end"] == image.fdes[addr]["end"] == addr + size, "callee FDE")
        source = row["source"]
        off = source["offset"]
        require(source["encoding"] == "binary" and source["length"] == size, "helper extent")
        blob = Path(source["path"]).read_bytes()[off:off+size]
        target = image.body(addr, size)
        require(digest(blob) == source["body_sha256"] and
                digest(target) == row["target_body_sha256"], "helper hashes")
        if row.get("relocations"):
            ref = row["relocations"]
            fields = json.loads(Path(ref["path"]).read_bytes())
            for key in ref["pointer"]:
                fields = fields[key]
            require(compare(blob, target, fields)["relocation_qualified"], "helper fixed bytes")
        else:
            require(blob == target, "linked helper")
    for slot, addr in GOT.items():
        require(image.slots[slot] == hex(addr), "GOT binding")
    pos = image._offset(".plt", RESUME)
    require(image.data[pos:pos+2] == b"\xff\x25", "resume stub")
    slot = RESUME + 6 + struct.unpack_from("<i", image.data, pos+2)[0]
    sec = image.secs[".rela.plt"]
    data = image.data[sec["offset"]:sec["offset"]+sec["size"]]
    info, = [v for at, v, _ in struct.iter_unpack("<QQq", data) if at == slot]
    symbols = list(image._symtab(".dynsym", ".dynstr"))
    require(info & 0xffffffff == 7 and symbols[info >> 32][0] == "_Unwind_Resume", "PLT")


def bindings(fields):
    names = {r["symbol"] for r in fields}
    out = {"_rjem_malloc": 0x64df480, "_rjem_sdallocx": 0x64df4a0, "_Unwind_Resume": RESUME}
    for role, addr in ([(r, a) for r, a, _, _ in HELPERS] +
                       [("12handle_error", 0x64df498), ("16panic_in_cleanup", 0x64df4c0)]):
        name, = [n for n in names if role in n]
        out[name] = addr
    require(set(out) == names, "closed symbol list")
    return out


def place(raw, fields, symbols):
    require(len(raw) == SIZE and len(fields) == 20, "extent")
    linked = bytearray(raw)
    for r in fields:
        p = r["offset"]
        dest = symbols[r["symbol"]]
        kind, op = (9, b"\xff\x15") if dest in GOT else (4, b"\xe8")
        require((r["kind"], r["width"], r["addend"]) == (kind, 4, -4), "RELA type")
        require(linked[p-len(op):p+4] == op + bytes(4), "field template")
        struct.pack_into("<i", linked, p, dest - 4 - (START + p))
    return bytes(linked)


def inspect(image, compiled):
    name, raw, fields, frame = compiled
    require(name == "gather" and image.fdes[START]["end"] == START + SIZE, "FDE")
    target = image.frame(START)
    for key in ("range", "cfa", "cie", "personality", "lsda", "sites", "types", "filters"):
        require(frame[key] == target[key], key)
    require(frame["sites"] == SITES, "nine LSDA rows")
    body = image.body(START, SIZE)
    stats = compare(raw, body, fields)
    require(stats["raw_equal_bytes"] == 713 and
            stats["non_relocation_bytes"] == stats["equal_non_relocation_bytes"] == 709, "counts")
    linked = place(raw, fields, bindings(fields))
    require(linked == body, "placement")
    return linked


def negatives(image, compiled, control, native):
    name, raw, fields, frame = compiled
    require(control[0] == name and fields == control[2] and frame == control[3], "control structure")
    offsets = compare(control[1], image.body(START, SIZE), fields)["non_relocation_difference_offsets"]
    require(list(offsets) == list(range(83, 98)) + list(range(150, 165)), "ordering control")
    for p in (82, 149):
        require(control[1][p:p+17] == raw[p+7:p+17] + raw[p:p+7], "imul and movabs")
    require("SpecFromIterNested" in native[0] and len(native[1]) == 573, "native collection")
    refs = {r["offset"]: r["symbol"] for r in native[2]}
    require("chain..Chain" in refs[435] and "4fold" in refs[435] and
            "21do_reserve_and_handle" in refs[491] and refs[517] == refs[555] and
            "drop_in_place" in refs[517] and "chain..Chain" in refs[517], "native helpers")
    return list(offsets)


def report(image, model, control, native):
    context(image)
    linked = inspect(image, model)
    offsets = negatives(image, model, control, native)
    name, raw, fields, frame = model
    symbols = bindings(fields)
    print("node #115", SHA256)
    print(hex(START), hex(START + SIZE), "raw 713/789 fixed 709/709 placed 789/789", digest(linked))
    print("unwind sites", frame["sites"])
    for r in fields:
        print(r["offset"], r["kind"], r["symbol"], hex(symbols[r["symbol"]]))
    print("default constant hoisting, differing fixed offsets", offsets)
    print("native collection", native[0], len(native[1]))
    record = dict(start=START, end=START+SIZE, symbol=name, raw=raw.hex(),
                  raw_sha256=digest(raw), placed_sha256=digest(linked),
                  raw_equal=713, fixed=709, fields=fields,
                  frame={k: v.hex() if isinstance(v, bytes) else v for k, v in frame.items()})
    doc = dict(target_sha256=SHA256, commands=COMMANDS, bindings=symbols, slots=GOT,
               sources={"gather.rs": digest((HERE / "gather.rs").read_bytes()),
                        str(SHIM): digest(SHIM.read_bytes())},
               records=[record], control_raw=control[1].hex(), control_fixed_diff=offsets,
               native=dict(symbol=native[0], raw=native[1].hex(), fields=native[2]))
    return linked, (json.dumps(doc, indent=2)+"\n").encode()


if __name__ == "__main__":
    image = load_target()
    model = build("model")
    require(model == build("model"), "two independent builds")
    linked, doc = report(image, model, build("control"), build("native"))
    for name, blob in (("placed.bin", linked), ("records.json", doc)):
        if "--write" in sys.argv:
            (HERE / name).write_bytes(blob)
        require((HERE / name).read_bytes() == blob, name)

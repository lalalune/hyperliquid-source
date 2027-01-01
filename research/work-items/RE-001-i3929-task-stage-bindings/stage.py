"""Check stage cleanup across the caller, Rust object and target unwind tables."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path.cwd() / "tools"))
from unwind_compare_115 import Object, cause, load_target, require, SHA256

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent / "RE-001-node115-entry-start/stage-cleanup-15dc090/stage.rs"
STAGE, FREE, RESUME = 0x15dc090, 0x64df4a0, 0x63f0a50
HELPERS = {"one": 0x15e7650, "zero": 0x15e7680}
ENTRY = 0x15e4ea0


def digest(data):
    return sha256(data).hexdigest()


def build():
    with TemporaryDirectory() as folder:
        obj = Path(folder) / "stage.o"
        subprocess.run(["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu",
                        "--edition=2021", "--crate-type=cdylib", "-O", "--emit=obj",
                        "stage.rs", "-o", str(obj)], check=True, cwd=SOURCE.parent)
        return obj.read_bytes()


def place(raw, base, fields):
    result = bytearray(raw)
    for field in fields:
        off = field["offset"]
        op = b"\xff\x25" if field["kind"] == 9 else b"\xe8"
        require(raw[off-len(op):off+4] == op + bytes(4), "operand")
        struct.pack_into("<i", result, off, field["destination"] + field["addend"] - base - off)
    return bytes(result)


def anchors(im):
    free = im.frame(ENTRY)
    require(free["range"] == 209, "caller extent")
    for offset, landing, action in [(31, 164, 0), (115, 122, 1)]:
        pc = ENTRY + offset
        require(im.body(pc, 5) == b"\xe8" + struct.pack("<i", STAGE - pc - 5), "caller")
        require((offset, 5, landing, action) in free["sites"], "caller unwind")
    require(im.slots[FREE] == hex(0x635de30), "allocator slot")
    names = [n for n, _, _ in im._symtab(".dynsym", ".dynstr")]
    rela = im.secs[".rela.plt"]
    raw = im.data[rela["offset"]:rela["offset"] + rela["size"]]
    slot, = [at for at, info, add in struct.iter_unpack("<QQq", raw)
             if info & 0xffffffff == 7 and add == 0 and names[info >> 32] == "_Unwind_Resume"]
    plt = im.secs[".plt"]
    require(plt["address"] <= RESUME <= plt["address"] + plt["size"] - 6, "PLT extent")
    pos = plt["offset"] + RESUME - plt["address"]
    require(im.data[pos:pos+6] == b"\xff\x25" + struct.pack("<i", slot - RESUME - 6), "resume")
    return slot


def proof(im, data):
    obj = Object(data)
    by_name = {}
    for names, sec, off, size in obj.functions():
        for name in names:
            by_name[name] = (sec, off, size)
    local = {}
    records = []
    for role, va in [*HELPERS.items(), ("dispose_stage", STAGE)]:
        if role != "dispose_stage":
            name, = [x for x in by_name if x.startswith(f"_ZN5stage{len(role)}{role}17h")]
            local[role] = name
            specs = {38: (9, "release_" + role, FREE)}
        else:
            name = role
            specs = {115: (9, "release", FREE), 135: (4, local["one"], HELPERS["one"]),
                     143: (4, "_Unwind_Resume", RESUME), 157: (4, local["zero"], HELPERS["zero"]),
                     165: (4, "_Unwind_Resume", RESUME)}
        sec, off, size = by_name[name]
        require(off == 0 and im.fdes[va]["end"] == va + size, "FDE extent")
        raw, _ = obj.body(sec, off, size)
        reloc = obj.relocations(sec)
        require(reloc.keys() == specs.keys(), "relocation offsets")
        fields = []
        for pos, (kind, label, dest) in specs.items():
            k, sym, add = reloc[pos]
            require((k, obj.symbol(sym), add, obj.syms[sym][3]) == (kind, label, -4, 0), "binding")
            if label in local.values():
                require(obj.syms[sym][2] == by_name[label][0], "defined helper")
            else:
                require(obj.syms[sym][2] == 0, "external")
            fields.append(dict(offset=pos, width=4, kind=k, symbol=label, addend=add, destination=dest))
        target = im.body(va, size)
        linked = place(raw, va, fields)
        require(linked == target, "placement")
        row = dict(start=va, end=va+size, symbol=name, raw=raw.hex(), source_body_sha256=digest(raw),
                   target_body_sha256=digest(target), raw_equal_bytes=sum(a == b for a,b in zip(raw,target)),
                   relocations=fields)
        records.append(row)
    c, t = obj.frame(sec, off), im.frame(STAGE)
    require(cause(c, t) == "padding" and c["cfa"].rstrip(b"\0") == t["cfa"].rstrip(b"\0"), "CFA")
    require(c["sites"] == t["sites"] == [(32, 5, 147, 0), (67, 5, 125, 0), (72, 97, 0, 0)], "sites")
    require(c["lsda"] == t["lsda"] and len(t["lsda"]) == 17, "LSDA")
    require(c["cie"] == t["cie"] and c["personality"] == t["personality"] == "rust_eh_personality", "CIE")
    return dict(node=SHA256, rust=digest(SOURCE.read_bytes()), resume_slot=anchors(im),
                records=records, sites=t["sites"], lsda=t["lsda"].hex(), fde=t["fde"],
                source_cfa=c["cfa"].hex(), target_cfa=t["cfa"].hex()), linked


def main():
    im = load_target()
    obj = build()
    require(obj == build(), "repeated compiler output")
    doc, body = proof(im, obj)
    record = doc["records"][-1]
    source = bytes.fromhex(record["raw"])
    for n in range(len(body)):
        bad = bytearray(body)
        bad[n] ^= 1
        require(place(source, STAGE, record["relocations"]) != bad, "bit change")
    for i in (1, 3):
        fields = [dict(x) for x in record["relocations"]]
        fields[i]["destination"] = fields[4-i]["destination"]
        require(place(source, STAGE, fields) != body, "wrong cleanup")
    for name, data in [("stage.json", (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode()),
                       ("stage-placed.bin", body)]:
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_bytes(data)
        require((HERE / name).read_bytes() == data, name)
    print("node", SHA256, "rust source", doc["rust"])
    print("caller", hex(ENTRY), "site+31 pad+164 action 0, site+115 pad+122 action 1")
    for r in doc["records"]:
        print(hex(r["start"]), r["raw_equal_bytes"], "raw,", r["end"]-r["start"], "placed", r["target_body_sha256"])
    print("LSDA", doc["lsda"], "CFA", doc["source_cfa"], doc["target_cfa"])
    print("rejected 169 one-bit changes and two swapped cleanup destinations")


if __name__ == "__main__":
    main()

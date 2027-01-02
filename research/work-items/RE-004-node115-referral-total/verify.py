"""Rebuild node #115 0x3c1ec40 (token-volume total, 429 B) from Rust and compare. No target execution."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, require
from elf_index import sections
from fde_extents import fde_extents

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SOURCE = "src/node115-fees/src/referral_total.rs"
FLAGS = ["--crate-type=lib", "--edition=2021", "--emit=obj", "-Copt-level=3", "-Coverflow-checks=on"]
START, END = 0x3C1EC40, 0x3C1EDED
CALLER, CALLER_SLOT = 0x2F107FF, 0x64E8BB8
SLOTS = {0x64E4EA8: 0x4524E40, CALLER_SLOT: START}
LOCATIONS = {0x646E990: ("l1/src/qtys/impl_ntl.rs", 682, 1)}
PLT, PC32, GOT = 4, 2, 9
BINDINGS = [
    (PC32, ".data.rel.ro.", 0x646E990, -4),
    (PLT, "tree_next", 0x37C6220, -4),
    (GOT, "report_overflow", 0x64E4EA8, -4),
]
CAPTURE = "std::hint::black_box(&mut *rows).next()"


def sha(blob):
    return sha256(blob).hexdigest()


def build(text=None):
    with tempfile.TemporaryDirectory() as temp:
        src = ROOT / SOURCE
        if text is not None:
            src = Path(temp) / "variant.rs"
            src.write_text(text)
        path = Path(temp) / "total.o"
        subprocess.run(["rustc", "+1.95.0", *FLAGS, str(src), "-o", str(path)], cwd=ROOT, check=True)
        return path.read_bytes()


def extract(obj):
    require(struct.unpack_from("<HH", obj, 16) == (1, 62), "expected x86-64 ET_REL")
    secs = sections(obj)
    data = {s["name"]: obj[s["offset"]:s["offset"] + s["size"]] for s in secs}
    names = data[".strtab"]
    syms = []
    for n, info, _, idx, value, length in struct.iter_unpack("<IBBHQQ", data[".symtab"]):
        name = names[n:names.index(0, n)].decode()
        if info & 15 == 3:
            name = secs[idx]["name"]
        syms.append((name, info & 15, idx, value, length))
    (name, _, idx, value, length), = [s for s in syms if s[1] == 2 and "total_volume17h" in s[0]]
    section = ".text." + name
    body = data[section]
    require(secs[idx]["name"] == section and value == 0 and length == len(body), "compiled function extent")
    return syms, data, section, name, body


def bind(syms, data, section, body):
    fields = []
    rows = struct.iter_unpack("<QQq", data[".rela" + section])
    for (off, info, addend), (kind, label, base, expected) in zip(rows, BINDINGS, strict=True):
        require(info >> 32 < len(syms), "relocation symbol index out of range")
        sym, _, _, pos, _ = syms[info >> 32]
        require(label in sym and pos == 0, "relocation symbol " + label)
        require(info & 0xffffffff == kind and addend == expected and body[off:off+4] == bytes(4),
                "unexpected relocation at " + hex(off))
        fields.append(dict(offset=off, width=4, kind=kind, addend=addend, symbol=sym, symbol_va=base))
    return fields


def validate(source, target, fields):
    result = compare(source, target, fields)
    require(result["relocation_qualified"], "non-relocation difference")
    for field in fields:
        off = field["offset"]
        disp = struct.unpack_from("<i", target, off)[0]
        require(START + off + disp == field["symbol_va"] + field["addend"], "destination")
    return result


def main():
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(sha(image) == SHA, "expected pinned #115")
    secs = sections(image)

    def read(va, length):
        s, = [s for s in secs if s["flags"] & 2 and s["type"] != 8
              and s["address"] <= va and va + length <= s["address"] + s["size"]]
        start = s["offset"] + va - s["address"]
        return image[start:start+length]

    _, frames, _ = fde_extents(image)
    frame, = [f for f in frames if f["start"] == START]
    require(frame["end"] == END and frame["section"] == ".text", "FDE changed")
    rela, = [s for s in secs if s["name"] == ".rela.dyn"]
    entries = list(struct.iter_unpack("<QQq", read(rela["address"], rela["size"])))

    def relative(address):
        (kind, addend), = [(k, a) for slot, k, a in entries if slot == address]
        require(kind == 8, "expected relative relocation")
        return addend

    for slot, va in SLOTS.items():
        require(relative(slot) == va, "wrong dynamic pointer")
    callers = [slot for slot, k, a in entries if k == 8 and a == START]
    require(callers == [CALLER_SLOT], "function pointer slots")
    call = read(CALLER, 6)
    require(call[:2] == bytes([0xFF, 0x15]) and CALLER + 6 + struct.unpack_from("<i", call, 2)[0] == CALLER_SLOT,
            "caller does not call through the slot")
    for location, expected in LOCATIONS.items():
        length, line, col = struct.unpack("<QII", read(location + 8, 16))
        require((read(relative(location), length).decode(), line, col) == expected, "location")
    obj = build()
    require(obj == build(), "independent objects differ")
    target = read(START, END - START)
    syms, data, section, name, body = extract(obj)
    require(len(body) == len(target), "length")
    fields = bind(syms, data, section, body)
    result = validate(body, target, fields)
    for i in range(len(target)):
        changed = bytearray(target)
        changed[i] ^= 1
        try:
            validate(body, changed, fields)
        except ValueError:
            continue
        raise ValueError(f"undetected change at +{i}")
    print("total_volume", hex(START), {k: result[k] for k in ("bytes", "raw_equal_bytes", "relocation_qualified")},
          len(fields), "relocations bound,", len(target), "one-bit corruptions rejected")
    text = (ROOT / SOURCE).read_text()
    require(text.count(CAPTURE) == 1, "capture marker")
    _, _, _, _, plain = extract(build(text.replace(CAPTURE, "rows.next()")))
    negative = dict(change="tree_next without black_box", bytes=len(plain),
                    relocation_qualified=len(plain) == len(target) and
                    compare(plain, target, [])["relocation_qualified"])
    require(negative == dict(change=negative["change"], bytes=589, relocation_qualified=False), "negative control")
    print("negative control:", negative)
    record = dict(method="total_volume", symbol=name, start=START, end=END, fde=frame["fde"],
                  target_hex=target.hex(), target_body_sha256=sha(target), source_offset=0,
                  source_body_sha256=sha(body), relocations=fields, comparison=result,
                  mutations_rejected=len(target))
    report = dict(target_sha256=SHA, source=SOURCE, source_sha256=sha((ROOT / SOURCE).read_bytes()),
                  rustc_flags=FLAGS, relative_slots={hex(k): hex(v) for k, v in SLOTS.items()},
                  caller=hex(CALLER), locations={hex(k): v for k, v in LOCATIONS.items()},
                  negative_control=negative, records=[record])
    for filename, out in [("records.json", json.dumps(report, indent=2)), ("rebuilt.hex", body.hex())]:
        path = HERE / filename
        if sys.argv[1:] == ["--write"]:
            path.write_text(out + "\n")
        require(path.read_text() == out + "\n", filename + " drift")
    print("RE-004 #115", SHA, "two identical objects, 1 function,", len(body), "bytes")


if __name__ == "__main__":
    main()

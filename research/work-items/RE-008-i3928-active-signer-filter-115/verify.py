"""Rebuild the node 115 active-signer predicate from Rust. Never link the node."""
import argparse
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, require
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x42302D0, 0x4230408
RING = 0x4553FD0
SLOTS = {0x64E4F48: (8, "", 0x3C3F5A0), 0x64DFB50: (6, "memcmp", 0),
         0x64E8D08: (8, "", 0x4224B30)}
# These are check-only expectations. The compiler sees no addresses.
FIELDS = [
    (57, 9, "resolve", 0x64E4F48),
    (128, 9, "memcmp", 0x64DFB50),
    (263, 4, ".text._ZN4core3ptr41drop_in_place$LT$probe..layout..Error$GT$17h1beda24d57d3b74eE", 0x42320D0),
    (280, 4, "_ZN5alloc11collections9vec_deque21VecDeque$LT$T$C$A$GT$16binary_search_by17h382bc71769462b83E", RING),
]


def extract(elf, section):
    code = elf.get_section_by_name(section)
    syms = elf.get_section_by_name(".symtab")
    fn, = syms.get_symbol_by_name(section.removeprefix(".text."))
    require(fn["st_info"]["type"] == "STT_FUNC" and fn["st_value"] == 0
            and fn["st_size"] == code.data_size and elf.get_section(fn["st_shndx"]).name == section,
            "object extent")
    fields = []
    for r in elf.get_section_by_name(".rela" + section).iter_relocations():
        sym = syms.get_symbol(r["r_info_sym"])
        name = sym.name or elf.get_section(sym["st_shndx"]).name
        fields.append(dict(symbol=name, offset=r["r_offset"], kind=r["r_info_type"],
                           addend=r["r_addend"], width=4))
    return code.data(), fields


def build(path, variant=None):
    archive = path / "libprobe.rlib"
    flags = ["--cfg", variant] if variant else []
    subprocess.run(["rustc", "+1.95.0", "--crate-type=rlib", "--edition=2024", "-Copt-level=3",
                    "-Coverflow-checks=yes", "-Ccodegen-units=16", *flags, "probe.rs", "-o", archive],
                   check=True, cwd=HERE)
    found = {}
    for member in subprocess.check_output(["ar", "t", archive], text=True).splitlines():
        if member.endswith(".o"):
            obj = ELFFile(io.BytesIO(subprocess.check_output(["ar", "p", archive, member])))
            for section in obj.iter_sections():
                if section.name == ".text.selected" or (
                    section.name.startswith(".text.") and "16binary_search_by17h" in section.name
                ):
                    key = "predicate" if section.name == ".text.selected" else "ring"
                    require(key not in found, "duplicate section")
                    found[key] = extract(obj, section.name)
    return found["predicate"], found["ring"]


def check(start, source, fields, target, expected):
    require(len(source) == len(target), "extent")
    raw = compare(source, target, fields)
    require(raw["relocation_qualified"], "instructions")
    bindings = {}
    for r, (off, kind, name, address) in zip(fields, expected, strict=True):
        require((r["offset"], r["kind"], r["width"], r["addend"]) == (off, kind, 4, -4)
                and source[off:off+4] == bytes(4), "field")
        require(r["symbol"] == name, "symbol")
        dest = start + off + 4 + struct.unpack_from("<i", target, off)[0]
        require(dest == address, "destination")
        require(bindings.setdefault(name, dest) == dest, "split binding")
    require(len(set(bindings.values())) == len(bindings), "alias")
    return dict(start=start, end=start + len(source), target_sha256=digest(target),
                source_body_sha256=digest(source), comparison=raw, bindings=bindings, relocations=fields)


def reject(call, reason):
    try:
        call()
    except ValueError as exc:
        require(str(exc) == reason, str(exc))
    else:
        raise ValueError(f"accepted {reason}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == SHA, "artifact")
    print(HERE.name, SHA)
    elf = ELFFile(io.BytesIO(image))
    fdes = {f["start"]: f["end"] for f in eh_frame_records(image)[1]}
    require(fdes[START] == END and fdes[RING] == 0x455419B and fdes[0x42320D0] == 0x423241A, "FDE")
    text, ro = (elf.get_section_by_name(n) for n in (".text", ".rodata"))

    def read(va, length):
        s, = [s for s in (text, ro) if s["sh_addr"] <= va and va + length <= s["sh_addr"] + s.data_size]
        pos = s["sh_offset"] + va - s["sh_addr"]
        return image[pos:pos+length]

    def edge(owner, site, opcode, dest):
        end = site + len(opcode) + 4
        require(owner <= site and end <= fdes[owner] and read(site, len(opcode)) == opcode
                and end + struct.unpack("<i", read(end-4, 4))[0] == dest, f"edge {site:#x}")

    dynsym = elf.get_section_by_name(".dynsym")
    slots = {}
    for r in elf.get_section_by_name(".rela.dyn").iter_relocations():
        address = r["r_offset"]
        if address in SLOTS:
            require(address not in slots, "duplicate GOT")
            slots[address] = (r["r_info_type"], dynsym.get_symbol(r["r_info_sym"]).name, r["r_addend"])
    require(slots == SLOTS and all(a in fdes for k, _, a in slots.values() if k == 8), "dynamic binding")
    edge(0x4224130, 0x4224150, b"\xff\x15", 0x64E8D08)
    edge(0x4224130, 0x4224227, b"\xe8", 0x3DACA10)
    edge(0x3DACA10, 0x3DACAD4, b"\xe8", START)
    edge(0x3DACA10, 0x3DACCC1, b"\xff\x15", 0x64E4F48)
    edge(0x3DACA10, 0x3DACC13, b"\xe8", 0x42320D0)
    edge(0x3DACA10, 0x3DACDDB, b"\xe8", RING)
    require(read(0x3DACAAD, 4) == bytes.fromhex("488b4a08") and
            read(0x3DACC83, 4) == bytes.fromhex("4c8b7208"), "stake offset")
    require(read(0x3C3F6EE, 22) == bytes.fromhex("8b454c41894424120f10453c410f1144240266b8a201")
            and read(0x3C3F75F, 4) == bytes.fromhex("66b89500"), "profile result")
    # Only the reachable missing-profile arm of the shared destructor is checked.
    edge(0x42320D0, 0x42320ED, b"\x48\x8d\x0d", 0x7C7828)
    base = 0x7C7828
    require(base + struct.unpack("<i", read(base + (149 - 61)*4, 4))[0] == 0x423228A
            and read(0x423228A, 6) == bytes.fromhex("5b415e415fc3"), "tag 149 cleanup")
    print("0x4224130 -> 0x3daca10 -> 0x42302d0, subsequent loop agrees on resolver, drop and ring")
    print("resolver OK 418, missing 149 -> 0x423228a")
    raw, record = HERE / "body.bin", HERE / "records.json"
    target = read(START, END - START)
    if args.rebuild or args.write:
        print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
        (ROOT / "work").mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
            a, b = Path(tmp) / "a", Path(tmp) / "b"
            a.mkdir()
            b.mkdir()
            (body, fields), (ring, refs) = build(a)
            require(((body, fields), (ring, refs)) == build(b), "reproducibility")
            print("two fresh objects agree")
            for variant, reason in [("wrong_key", "extent"), ("wrong_resolver", "symbol")]:
                (bad, altered), _ = build(b, variant)
                if reason == "symbol":
                    require(body == bad, "same-code control")
                reject(lambda: check(START, bad, altered, target, FIELDS), reason)
                print("rejected", variant, len(bad), reason)
    else:
        data = json.loads(record.read_text())
        body, fields = raw.read_bytes(), data["relocations"]
        ring, refs = bytes.fromhex(data["ring"]["object_hex"]), data["ring"]["relocations"]
    result = check(START, body, fields, target, FIELDS)
    ring_fields = [(off, 9, "memcmp", 0x64DFB50) for off in (68, 180, 264, 369, 412)]
    result["ring"] = check(RING, ring, refs, read(RING, fdes[RING] - RING), ring_fields)
    result["ring"]["object_hex"] = ring.hex()
    for i, row in enumerate(fields):
        corrupt = bytearray(target)
        corrupt[row["offset"]] ^= 1
        reject(lambda: check(START, body, fields, corrupt, FIELDS), "destination")
        swapped = [dict(r) for r in fields]
        swapped[i]["symbol"] = fields[i ^ 1]["symbol"]
        reject(lambda: check(START, body, swapped, target, FIELDS), "symbol")
    reject(lambda: check(START, bytes([body[0]^1])+body[1:], fields, target, FIELDS), "instructions")
    print("rejected opcode flip and all four displacement and symbol changes")
    result.update(node115_sha256=SHA, dynamic=slots, inputs={
        p.name: digest(p.read_bytes()) for p in (HERE/"probe.rs", ROOT/"src/node115-base/src/l1_map.rs",
        HERE.parent/"RE-012-node115-home-node-gate/model/l1/src/lib.rs")})
    data = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.write:
        raw.write_bytes(body)
        record.write_text(data)
    require(raw.read_bytes() == body and record.read_text() == data, "packet drift")
    print(hex(START), hex(END), result["comparison"])
    print("existing ring helper", hex(RING), result["ring"]["comparison"])


if __name__ == "__main__":
    main()

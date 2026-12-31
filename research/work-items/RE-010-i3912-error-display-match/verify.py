"""RE-010 #3912. Rebuild and bind the complete node #115 Display FDE."""
from collections import Counter
import hashlib
from io import BytesIO
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

from generate import CRATE, DISPLAY, HERE, VECTORS, source

ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import action_wire_error_display_115 as target
from byte_progress import compare

RUST = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=on"]
FLAGS = ["-Clto=thin", "--crate-type=lib", "--emit=obj,link", "--crate-name=failure"]
START = 0x46ef710
TABLE = 0x7d8c1c
# Destination of the RIP-relative field for each indirect reference.
SLOTS = {0x1680500: 0x64df6f0, 0x1688740: 0x64e0a78, 0x1689420: 0x64df6c8,
         0x44e5c20: 0x64e5a68}


def require(ok, label):
    if not ok:
        raise ValueError(label)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build(path, code):
    (path / "failure.rs").write_text(code)
    for f in (DISPLAY / "nested.rs", HERE / "replay.rs", VECTORS):
        (path / f.name).write_bytes(f.read_bytes())
    subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--quiet",
                    "--manifest-path", str(CRATE / "Cargo.toml"), "--target-dir", "target"],
                   cwd=path, check=True)
    deps = ["-L", "dependency=target/debug/deps"]
    subprocess.run(RUST + FLAGS + deps + ["--extern", "action_wire=target/debug/libaction_wire.rlib",
                                          "failure.rs"], cwd=path, check=True)
    subprocess.run(RUST + deps + ["--extern", "failure=libfailure.rlib", "replay.rs"],
                   cwd=path, check=True)
    subprocess.run(["./replay"], cwd=path, check=True)
    archive = "libfailure.rlib"
    member, = [s for s in subprocess.check_output(["ar", "t", archive], cwd=path,
                                                  text=True).splitlines() if s.endswith(".o")]
    obj = (path / "failure.o").read_bytes()
    require(subprocess.check_output(["ar", "p", archive, member], cwd=path) == obj, "rlib object")
    return obj


def place(source_bytes, fields):
    placed = bytearray(source_bytes)
    for r in fields:
        off = r["offset"]
        require(placed[off:off+4] == bytes(4), "unbound field")
        struct.pack_into("<i", placed, off, r["destination"] + r["addend"] - START - off)
    return bytes(placed)


def verify_table(elf, symtab, name, targets, img):
    table = elf.get_section_by_name(".rodata." + name)
    require(table.data() == bytes(418 * 4), "unbound table")
    rels = elf.get_section_by_name(".rela" + table.name)
    placed = bytearray()
    for i, r in enumerate(rels.iter_relocations()):
        symbol = symtab.get_symbol(r["r_info_sym"])
        require(elf.get_section(symbol["st_shndx"]).name == ".text." + name and
                symbol["st_value"] == 0 and r["r_info_type"] == 2 and r["r_offset"] == 4*i,
                "jump RELA")
        placed.extend(struct.pack("<i", START + r["r_addend"] - TABLE - 4*i))
    expected = img.read(TABLE, 418 * 4)
    require(placed == expected and len(set(targets)) == 418, "table placement")
    for off in range(0, len(placed), 4):
        placed[off] ^= 1
        require(placed != expected, "mutated entry")
        placed[off] ^= 1
    return sha(placed)


def destinations(img, rows):
    # Derive the ordered object references from the independent instruction
    # decoder. Arm 201 jumps into arm 200 after loading its first formatter.
    yield "table", TABLE, 0
    for tag, _, kind, text, args in sorted(rows, key=lambda row: row[1]):
        if kind == "S":
            yield "literal", text, args
            continue
        seen = set()
        for formatter, (source_kind, value) in args:
            if formatter in seen:
                continue
            seen.add(formatter)
            if source_kind == "va":
                yield "constant", value, 8
            yield "formatter", formatter, 0
            if tag == 201:
                break
        if tag != 201:
            yield "template", text, target.parse_template(img, text)[1]
            yield "write", 0x1680500, 0


def bindings(elf, symtab, section, img, rows):
    rels = elf.get_section_by_name(".rela" + section.name)
    fields, functions = [], {}
    for r, (role, dest, length) in zip(rels.iter_relocations(), destinations(img, rows), strict=True):
        symbol = symtab.get_symbol(r["r_info_sym"])
        idx = symbol["st_shndx"]
        sec = elf.get_section(idx) if isinstance(idx, int) else None
        name = symbol.name or sec.name
        kind, offset = r["r_info_type"], r["r_offset"]
        require(r["r_addend"] == -4 and kind == (9 if dest in SLOTS else 2), "kind/addend")
        if length:
            start = symbol["st_value"]
            require(sec.name.startswith(".rodata") and (symbol["st_size"] or sec.data_size) == length
                    and sec.data()[start:start+length] == img.read(dest, length), "data " + hex(dest))
        elif role == "table":
            require(name == ".rodata." + section.name[6:] and offset == 10, "jump table")
        else:
            require(symbol["st_value"] == 0, "function offset")
            if role == "write":
                require(name.endswith("4core3fmt5write"), "writer")
            else:
                require("Display" in name or "Debug" in name, "formatter symbol")
                require(functions.setdefault(name, dest) == dest, "formatter binding")
            if kind == 9:
                require(img.rel[SLOTS[dest]] == dest, "RELATIVE")
        fields.append(dict(offset=offset, width=4, kind=kind, addend=-4, symbol=name, role=role,
                           destination=SLOTS.get(dest, dest), referent=dest, data_length=length))
    require(len(functions) == len(set(functions.values())) == 26, "formatter bijection")
    require(Counter(r["kind"] for r in fields) == {2: 503, 9: 93}, "RELA counts")
    return fields


def replay():
    compiler = subprocess.check_output(RUST[:2]+["-vV"], text=True)
    require("release: 1.95.0" in compiler and "LLVM version: 22.1.2" in compiler
            and "host: x86_64-unknown-linux-gnu" in compiler, "compiler")
    print(compiler.strip())
    code = source()
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as d:
        obj = build(Path(d), code)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as d:
        require(obj == build(Path(d), code), "repeat build")
    print("Two identical objects, 550 writer fixtures per rlib")
    elf = ELFFile(BytesIO(obj))
    symtab = elf.get_section_by_name(".symtab")
    symbol, = [s for s in symtab.iter_symbols() if s["st_info"]["type"] == "STT_FUNC"
               and "failure..Failure$u20$as$u20$core..fmt..Display" in s.name]
    section = elf.get_section(symbol["st_shndx"])
    body = section.data()
    require(section.name == ".text." + symbol.name and symbol["st_value"] == 0 and
            symbol["st_size"] == len(body) == 14879, "STT_FUNC")
    img, rows, targets, lo, end, cases, bad, _ = target.build(target.TARGET.read_bytes())
    require((lo, end, cases, bad) == (START, START+len(body), 12540, 0), "FDE and static cases")
    print(target.DIGEST)
    raw = img.read(lo, end-lo)
    table_hash = verify_table(elf, symtab, symbol.name, targets, img)
    fields = bindings(elf, symtab, section, img, rows)
    linked = place(body, fields)
    require(linked == raw, "linked body")
    check = compare(body, raw, fields)
    require(check["relocation_qualified"] and check["non_relocation_bytes"] == 12495, "mask")
    corrupt = bytearray(raw)
    for i in range(len(raw)):
        corrupt[i] ^= 1
        require(corrupt != linked, "changed target")
        corrupt[i] ^= 1
    for r in fields:
        r["destination"] += 1
        require(place(body, fields) != raw, "shifted binding")
        r["destination"] -= 1
    require(place(body[:-1], fields) != raw, "truncation")
    print(f"{lo:#x}..{end:#x} raw {check['raw_equal_bytes']}/14879, 12495/12495 outside RELA")
    print("14879/14879 after binding, 418 jump entries, 26 formatters, 12540 static cases")
    print("Rejected 14879 target changes, 596 shifted bindings, 418 table mutations and truncation")
    record = dict(target_sha256=target.DIGEST, start=lo, end=end, symbol=symbol.name,
                  compiler=compiler, rust=RUST+FLAGS, object_sha256=sha(obj),
                  generated_rust_sha256=sha(code.encode()), writer_cases_sha256=sha(VECTORS.read_bytes()),
                  target_body_sha256=sha(raw), target_hex=raw.hex(), source_body_sha256=sha(body),
                  table_sha256=table_hash, arm_offsets=[t-lo for t in targets],
                  relocations=fields, comparison=check)
    return {"records.json": json.dumps(record, indent=2, sort_keys=True)+"\n", "rebuilt.hex": body.hex()+"\n"}


if __name__ == "__main__":
    for name, value in replay().items():
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_text(value)
        require((HERE / name).read_text() == value, "stale " + name)
        print(name, sha(value.encode()))

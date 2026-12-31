"""RE-010 #3912. Independent Rule-H-strict match of the 11th Action serializer dispatcher 0x2bcbbf0."""
from collections import Counter
import hashlib
from io import BytesIO
import json
from pathlib import Path
import platform
import re
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ORIG = ROOT / "research/work-items/RE-010-i3912-action-serializer-match"
sys.path.insert(0, str(ORIG))
sys.path.insert(0, str(ROOT / "tools"))

from generate import SCHEMA, VARIANTS, source  # noqa: E402
import action_tag_serialize_115 as model  # noqa: E402
from byte_progress import compare  # noqa: E402

TARGET_VA = 0x2BCBBF0
MODE = "spot"
RUST = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=on"]
FLAGS = ["-Clto=thin", "--crate-name=serializer_2bcbbf0", "--crate-type=lib", "--emit=obj,link"]

# The compared object is Linux x86-64. A compiler on another host has to be told so; the replay then runs a second build of the same
# source for that host, because the Linux one cannot run there.
TRIPLE = "x86_64-unknown-linux-gnu"
NATIVE = (sys.platform, platform.machine()) == ("linux", "x86_64")


def require(cond, label):
    if not cond:
        raise ValueError(label)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def build(path: Path, code: str):
    (path / "serializer.rs").write_text(code)
    (path / "variants.rs").write_bytes(VARIANTS.read_bytes())
    (path / "dispatch_model.rs").write_bytes(SCHEMA.read_bytes())
    (path / "replay.rs").write_text("fn main(){ serializer_2bcbbf0::exercise(); }")
    if not NATIVE:
        subprocess.run(RUST + FLAGS + ["--target", TRIPLE, "--out-dir", "linux", "serializer.rs"], cwd=path, check=True)
    subprocess.run(RUST + FLAGS + ["serializer.rs"], cwd=path, check=True)
    subprocess.run(
        RUST + ["--extern", "serializer_2bcbbf0=libserializer_2bcbbf0.rlib", "replay.rs"],
        cwd=path,
        check=True,
    )
    output = subprocess.check_output(["./replay"], cwd=path)
    archive = "libserializer_2bcbbf0.rlib"
    if not NATIVE:
        path = path / "linux"
    obj = (path / "serializer_2bcbbf0.o").read_bytes()
    (member,) = [
        s for s in subprocess.check_output(["ar", "t", archive], cwd=path, text=True).splitlines() if s.endswith(".o")
    ]
    require(subprocess.check_output(["ar", "p", archive, member], cwd=path) == obj, "rlib object")
    return obj, output


def check_replay(copy, output: bytes):
    rows = []
    cases = list(range(92)) + [20] * 134 + [28, 28, 22, 22]
    for case, index in enumerate(cases):
        (names, payload, unit, _), _ = copy["arms"][copy["entries"][index]]
        if unit != "-":
            value = unit
        elif payload == "load-u32@self+8":
            value = "spot=" + str({226: 0, 227: 2**32 - 1}.get(case, 0x44332211))
        elif payload == "load-u64@self+16,load-u64@self+24":
            x, y = {228: (0, 1), 229: (2**64 - 1, 2**64 - 2)}.get(case, (2, 3))
            value = f"stream={x},{y}"
        else:
            value = payload
        rows.extend([" ".join([str(index), *names, value])] * 2)
    require(output.decode().splitlines() == rows and len(rows) == 460, "typed handoffs")


def bind_table(elf, symtab, copy, img):
    table = copy["table"]
    data = bytearray(elf.get_section_by_name(".rodata.dispatch").data())
    require(data == bytes(92 * 4), "unbound table")
    rels = elf.get_section_by_name(".rela.rodata.dispatch")
    for tag, r in enumerate(rels.iter_relocations()):
        symbol = symtab.get_symbol(r["r_info_sym"])
        require(
            symbol["st_value"] == 0
            and elf.get_section(symbol["st_shndx"]).name == ".text.dispatch"
            and r["r_info_type"] == 2
            and r["r_offset"] == tag * 4,
            "table RELA",
        )
        struct.pack_into("<i", data, tag * 4, copy["start"] + r["r_addend"] - table - tag * 4)
    native = img.read(table, 368)
    require(data == native and rels.num_relocations() == 92, "jump table")
    for off in range(0, len(data), 4):
        data[off] ^= 1
        require(data != native, "shifted table entry")
        data[off] ^= 1
    return sha(data)


def operands(copy, img):
    start = copy["start"]
    refs = {copy["body"] - 13 - start: ("table", copy["table"], None)}
    for index, entry in enumerate(copy["entries"]):
        (names, _payload, unit, callee), path = copy["arms"][entry]
        strings = iter((*names, unit) if unit != "-" else names)
        for pc, length in path:
            n, effect = model.step(img.read(pc, length), pc)
            require(n == length, "instruction extent")
            if effect[0] == "set" and effect[2][0] == "addr":
                dest = effect[2][1]
                literal = next(strings).encode()
                require(img.read(dest, len(literal)) == literal, "target name")
                ref = ("string", dest, literal)
            elif effect[0] == "call":
                require(callee == effect[1] and callee in img.fdes, "child FDE")
                ref = ("call", callee, "unit" if unit != "-" else f"child_{index}")
            else:
                continue
            off = pc + n - 4 - start
            require(refs.setdefault(off, ref) == ref, "inconsistent shared operand")
        require(next(strings, None) is None, "missing name")
    return refs


def bindings(elf, symtab, copy, img):
    refs = operands(copy, img)
    result = []
    for r in elf.get_section_by_name(".rela.text.dispatch").iter_relocations():
        off = r["r_offset"]
        role, dest, value = refs.pop(off)
        symbol = symtab.get_symbol(r["r_info_sym"])
        sec = elf.get_section(symbol["st_shndx"])
        name = symbol.name or sec.name
        kind = r["r_info_type"]
        require(kind == (4 if role == "call" else 2) and r["r_addend"] == -4, "kind/addend")
        if role == "table":
            require(name == ".rodata.dispatch" and symbol["st_value"] == 0, "table")
        elif role == "call":
            require(value + "17h" in name and symbol["st_value"] == 0, "receiver " + name)
        else:
            at = symbol["st_value"]
            require(
                sec.name.startswith(".rodata")
                and (symbol["st_size"] or sec.data_size) == len(value)
                and sec.data()[at : at + len(value)] == value,
                "object name",
            )
            value = value.decode()
        result.append(
            dict(
                offset=off,
                width=4,
                kind=kind,
                addend=-4,
                symbol=name,
                role=role,
                value=value,
                destination=dest,
            )
        )
    require(not refs and Counter(r["kind"] for r in result) == {2: 372, 4: 90}, "operand coverage")
    return result


def place(body: bytes, start: int, fields: list[dict]) -> bytes:
    placed = bytearray(body)
    for r in fields:
        off = r["offset"]
        require(placed[off : off + 4] == bytes(4), "object field")
        struct.pack_into("<i", placed, off, r["destination"] + r["addend"] - start - off)
    return bytes(placed)


def run():
    compiler = subprocess.check_output(RUST[:2] + ["-vV"], text=True)
    require(
        "release: 1.95.0" in compiler
        and "LLVM version: 22.1.2" in compiler
        and (not NATIVE or "host: x86_64-unknown-linux-gnu" in compiler),
        "compiler",
    )
    data = (ROOT / model.BINARY).read_bytes()
    require(sha(data) == model.SHA256, "target")
    img = model.Image(data)
    copy = model.decode_copy(img, TARGET_VA)
    spec = model.default_spec()
    spec = dict(spec, by_value={**spec.get("by_value", {}), TARGET_VA: spec["by_value"][0x2bce570]}) if "by_value" in spec else spec
    # verify 0x2bcbbf0 has exact same 92-arm names/payloads/units as 0x2bce570
    ref = model.decode_copy(img, 0x2bce570)
    for i in range(92):
        (n1, p1, u1, _), _ = copy["arms"][copy["entries"][i]]
        (n2, p2, u2, _), _ = ref["arms"][ref["entries"][i]]
        require((n1, p1, u1) == (n2, p2, u2), f"arm {i} mismatch")
    code = source(MODE)
    work_dir = ROOT / "work"
    work_dir.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work_dir) as d1:
        obj1, out1 = build(Path(d1), code)
    with tempfile.TemporaryDirectory(dir=work_dir) as d2:
        obj2, out2 = build(Path(d2), code)
    require((obj1, out1) == (obj2, out2), "repeat build reproducibility")

    check_replay(copy, out1)
    start, end = copy["start"], copy["end"]
    raw = img.read(start, end - start)
    elf = ELFFile(BytesIO(obj1))
    symtab = elf.get_section_by_name(".symtab")
    (symbol,) = symtab.get_symbol_by_name("dispatch")
    section = elf.get_section(symbol["st_shndx"])
    body = section.data()
    require(
        section.name == ".text.dispatch"
        and symbol["st_info"]["type"] == "STT_FUNC"
        and symbol["st_value"] == 0
        and symbol["st_size"] == len(body) == len(raw) == copy["covered"],
        "FDE and function",
    )
    table_hash = bind_table(elf, symtab, copy, img)
    fields = bindings(elf, symtab, copy, img)
    check = compare(body, raw, fields)
    placed = place(body, start, fields)
    require(check["relocation_qualified"] and placed == raw, "linked body")

    corrupt = bytearray(raw)
    for i in range(0, len(raw), 17):
        corrupt[i] ^= 1
        require(corrupt != placed, "target mutation")
        corrupt[i] ^= 1
    for r in fields:
        r["destination"] += 1
        require(place(body, start, fields) != raw, "changed binding")
        r["destination"] -= 1
    require(place(body[:-1], start, fields) != raw, "truncation")

    print(
        f"PASS {start:#x}..{end:#x} ({len(body)} B): raw {check['raw_equal_bytes']}/{len(body)}, "
        f"{check['non_relocation_bytes']}/{check['non_relocation_bytes']} unmasked, "
        f"all {len(body)} placed, 2 clean builds identical, 460 Rust handoffs, 462 shifted-binding controls rejected"
    )
    row = dict(
        start=start,
        end=end,
        mode=MODE,
        source_offset=0,
        object_sha256=sha(obj1),
        generated_rust_sha256=sha(code.encode()),
        replay_sha256=sha(out1),
        target_body_sha256=sha(raw),
        source_body_sha256=sha(body),
        table=copy["table"],
        table_sha256=table_hash,
        arm_offsets=[t - start for t in copy["entries"]],
        relocations=fields,
        comparison=check,
    )
    meta = dict(
        target_sha256=model.SHA256,
        compiler=compiler.strip(),
        rust=RUST + FLAGS,
        records=[row],
    )
    return {"records.json": json.dumps(meta, indent=2, sort_keys=True) + "\n", "rebuilt.hex": body.hex() + "\n"}


if __name__ == "__main__":
    require(NATIVE or sys.argv[1:] != ["--write"], "records are written on Linux x86-64 only")
    out = run()
    if not NATIVE:
        # The compiler record names the host of the original build; every other line of it must be equal.
        out["records.json"], n = re.subn(r"(?<=\\nhost: )[a-z0-9_-]+", TRIPLE, out["records.json"], count=1)
        require(n == 1, "compiler host")
    for name, value in out.items():
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_text(value)
        require((HERE / name).read_text() == value, "stale " + name)

"""Offline RE-004 caller proof. Run from checkout root with assertions enabled."""
import io
import json
import os
import re
import struct
import subprocess as sp
import tempfile
from hashlib import sha256
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
MODULE = Path("src/node115-decimal96-conversion")
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START = 0x5c44b40
PEER = 0x5f7e420
HELPERS = {
    "__floattidf": 0x63f0160, "__udivti3": 0x63efec0, "__floatuntidf": 0x63f00d0,
    "__powidf2": 0x63f0080, "round": 0x63efe40,
    "_RNvNtNtCsgEmfK2I1SDS_4core9panicking11panic_const24panic_const_mul_overflow": 0x1681dc0,
}


def digest(data):
    return sha256(data).hexdigest()


def output(*args):
    return sp.check_output(args, text=True).strip()


def build(tmp):
    rust = ["rustc", "+1.95.0"]
    version = output(*rust, "-vV")
    assert "host: x86_64-unknown-linux-gnu" in version
    commit = re.search(r"commit-hash: (\w+)", version)[1]
    print(version.splitlines()[0], cs.__version__, elftools.__version__)
    prefix = output(*rust, "--print", "sysroot") + "/lib/rustlib/src/rust"
    cargo = ["cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release",
             "-j2", "--manifest-path", "src/exchange/Cargo.toml", "-p", "rust_decimal",
             "--target-dir", tmp, "--lib", "--", "--cfg", 'feature="std"',
             "--remap-path-prefix", f"{prefix}=/rustc/{commit}"]
    sp.run(cargo, env=dict(os.environ, RUSTFLAGS="-C overflow-checks=yes"), check=True)
    deps = tmp / "release/deps"
    archive, = deps.glob("librust_decimal-*.rlib")
    sp.run(["cargo", "+1.95.0", "build", "--locked", "--offline", "--release", "-j2",
            "--target-dir", tmp, "--manifest-path", MODULE / "Cargo.toml"], check=True)
    sp.run([*rust, "--edition=2024", "-O", HERE / "check.rs", "-L", f"dependency={deps}",
            "--extern", f"rust_decimal={archive}", "--extern",
            f"node115_decimal96_conversion={tmp}/release/libnode115_decimal96_conversion.rlib",
            "-o", tmp / "check"], check=True)
    with (MODULE / "tests/fixtures.tsv").open() as fixtures:
        print(sp.check_output([tmp / "check"], stdin=fixtures, text=True).strip())
    found = []
    for member in output("ar", "t", archive).splitlines():
        if member.endswith(".o"):
            obj = ELFFile(io.BytesIO(sp.check_output(["ar", "p", archive, member])))
            for sec in obj.iter_sections():
                if sec.name.startswith(".text.") and "ToPrimitive$GT$6to_f64" in sec.name:
                    found.append((obj, sec))
    result, = found
    return result


def registered():
    rows = {}
    for shard in ("dep-other", "dep-native-libraries-01", "dep-rust-core-01", "dep-vendored-crates-01"):
        for row in json.loads(Path(f"research/byte-windows/{shard}.json").read_bytes())["windows"]:
            if row["start"] in {START, PEER, *HELPERS.values()}:
                assert row["start"] not in rows and row["target"] == "node115"
                rows[row["start"]] = row
    return rows


def source(row):
    s = row["source"]
    with open(s["path"], "rb") as f:
        f.seek(s["offset"])
        body = f.read(row["end"] - row["start"])
    assert digest(body) == s["body_sha256"]
    return body


def peer_ten(rows):
    # Read previously linked GCC fields, without inspecting the decimal caller.
    path = Path(rows[PEER]["source"]["path"]).with_name("linked-comparison.json")
    with path.open() as f:
        item, = (json.loads(line.rstrip(",\n")) for line in f
                 if line.startswith('{"id":"node115-vendor-5f7e420"'))
    code = source(rows[PEER])
    refs = [(i, dest) for i, kind, sym, dest, add in item["builds"][0]["fields"]
            if (kind, sym, add) == (2, ".LC138", -4)]
    assert len(refs) == 2
    for i, dest in refs:
        assert PEER + i + 4 + struct.unpack_from("<i", code, i)[0] == dest
        print(f"peer .LC138 {PEER+i:#x} -> {dest:#x}")
    ten, = {dest for _, dest in refs}
    return ten


def frame(elf, row):
    # zR CIE, DW_EH_PE_pcrel | sdata4. Read actual FDE header, not next start.
    sec = elf.get_section_by_name(".eh_frame")
    base = sec["sh_addr"]
    fde = 0xfde194
    size, back, delta, span = struct.unpack_from("<IIiI", sec.data(), fde - base)
    cie = fde + 4 - back
    assert sec.data()[cie-base+4:cie-base+17] == bytes.fromhex("00000000017a5200017810011b")
    assert size == 72 and fde + 8 + delta == START and START + span == row["end"]
    print(f"FDE {fde:#x} CIE {cie:#x} [{START:#x},{START+span:#x})")


def data_target(obj, sym, ro, rb, rel, data, db, ten):
    sec = obj.get_section(sym["st_shndx"])
    off = sym["st_value"]
    if sec.name.startswith(".rodata.cst"):
        width = int(sec.name.split("cst")[1])
        value = sec.data()[off:off+width]
        hits = [rb + m.start() for m in re.finditer(b"(?=" + re.escape(value) + b")", ro)
                if (rb + m.start()) % width == 0]
        print("constant", value.hex(), "aligned hits", len(hits))
        if value == struct.pack("<d", 10.0):
            assert ten in hits
            return ten
        assert value == struct.pack("<dd", -0.0, -0.0)
        unique, = hits
        return unique
    assert sec.name.startswith(".data.rel.ro") and off == 0 and len(sec.data()) == 24
    pointer, = obj.get_section_by_name(".rela" + sec.name).iter_relocations()
    assert pointer["r_info_type"] == 1 and pointer["r_offset"] == 0
    file = obj.get_section_by_name(".symtab").get_symbol(pointer["r_info_sym"])
    pos = file["st_value"] + pointer["r_addend"]
    n, line, col = struct.unpack_from("<QII", sec.data(), 8)
    path = obj.get_section(file["st_shndx"]).data()[pos:pos+n]
    assert path.endswith(b"/library/core/src/num/mod.rs")
    loc, = [va for va, dst in rel.items() if db <= va <= db+len(data)-24
            and rb <= dst < rb+len(ro) and data[va-db+8:va-db+24] == sec.data()[8:]
            and ro[dst-rb:dst-rb+n] == path]
    print("R_X86_64_64", path.decode(), line, col, hex(rel[loc]), hex(loc))
    return loc


def cfg(body, fields):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    ins = {i.address: i for i in md.disasm(body, START)}
    assert sum(i.size for i in ins.values()) == len(body)
    todo, seen, uses = [START], set(), set()
    branches = 0
    while todo:
        va = todo.pop()
        if va in seen:
            continue
        seen.add(va)
        i = ins[va]
        end = va + i.size
        for op in i.operands:
            if op.type == cs.x86.X86_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP:
                off = va + i.disp_offset - START
                # Capstone 5.0.7 reports disp_size=2 for 66 0f 57 05.
                # All ten fields end their instruction. Verify the encoded bytes.
                assert i.size - i.disp_offset == 4
                assert struct.unpack_from("<i", i.bytes, i.disp_offset)[0] == op.mem.disp
                assert end + op.mem.disp == fields[off]
                uses.add(off)
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.x86.X86_OP_IMM
            todo.append(i.operands[0].imm)
            branches += 1
        if i.mnemonic not in ("jmp", "ret") and end < START + len(body):
            todo.append(end)
        if i.group(cs.CS_GRP_CALL) or i.mnemonic == "ret" or i.disp_offset and va+i.disp_offset-START in fields:
            print(f"{va:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
    assert seen == set(ins) and uses == set(fields)
    assert ins[max(ins)].mnemonic == "call"
    print("reachable", len(seen), "direct branches", branches)


def compare(raw, caller, expected):
    cursor = 0
    for pos, operand in sorted(expected.items()):
        if len(operand) != 4 or pos < 0 or pos + 4 > len(raw) or len(raw) != len(caller):
            return False
        if pos < cursor or caller[cursor:pos] != raw[cursor:pos] or caller[pos:pos+4] != operand:
            return False
        cursor = pos + 4
    return caller[cursor:] == raw[cursor:]


def verify(obj, sec):
    rows = registered()
    raw = sec.data()
    assert raw == source(rows[START])
    print(sec.name, len(raw), digest(raw))
    print("object hex", raw.hex())
    target = Path("artifacts/node/115/hl-node").read_bytes()
    assert digest(target) == TARGET
    print("node115", TARGET)
    elf = ELFFile(io.BytesIO(target))
    frame(elf, rows[START])
    text, ro, data, got = [elf.get_section_by_name(k) for k in (".text", ".rodata", ".data.rel.ro", ".got")]
    code, tb = text.data(), text["sh_addr"]
    rel = {v: dest for v, kind, dest in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
           if kind == 8}
    for va in [PEER, *HELPERS.values()]:
        body = source(rows[va])
        assert body == code[va-tb:rows[va]["end"]-tb] and digest(body) == rows[va]["target_body_sha256"]
        print(rows[va]["id"], hex(va), len(body), digest(body))
    ten = peer_ten(rows)
    fields, expected = {}, {}
    symbols = obj.get_section_by_name(".symtab")
    for r in obj.get_section_by_name(".rela" + sec.name).iter_relocations():
        sym = symbols.get_symbol(r["r_info_sym"])
        off, add, kind = r["r_offset"], r["r_addend"], r["r_info_type"]
        name = sym.name
        if kind == 9:
            helper = HELPERS[name]
            dest, = [v for v, fn in rel.items() if fn == helper
                     and got["sh_addr"] <= v < got["sh_addr"] + got["sh_size"]]
            label = f"GOTPCREL {name} -> {helper:#x}"
        else:
            assert kind == 2
            dest = data_target(obj, sym, ro.data(), ro["sh_addr"], rel, data.data(), data["sh_addr"], ten)
            label = "PC32 " + (name or obj.get_section(sym["st_shndx"]).name.split("..")[0])
        assert add == -4 and off not in fields and raw[off:off+4] == bytes(4)
        fields[off] = dest
        expected[off] = struct.pack("<i", dest + add - (START + off))
        print(f"+{off:#05x} R_X86_64_{label} A={add} S={dest:#x} predicted={expected[off].hex()}")
    assert len(fields) == 10
    caller = code[START-tb:rows[START]["end"]-tb]
    assert digest(caller) == rows[START]["target_body_sha256"]
    assert compare(raw, caller, expected)
    cfg(caller, fields)
    diffs = [i for i, (a, b) in enumerate(zip(raw, caller)) if a != b]
    print("raw differences", len(diffs), " ".join(hex(i) for i in diffs))
    print("equal raw", len(raw)-len(diffs), "non-field", len(raw)-40,
          "predicted fields", len(expected)*4, "total", len(raw), digest(caller))
    for off in [0, *fields]:
        corrupt = bytearray(caller)
        corrupt[off] ^= 1
        assert not compare(raw, corrupt, expected)
    alt = ro["sh_addr"] + ro.data().find(struct.pack("<d", 10.0), ten - ro["sh_addr"] + 8)
    assert alt > ten and alt % 8 == 0
    pos, = [off for off, dest in fields.items() if dest == ten]
    wrong = dict(expected)
    wrong[pos] = struct.pack("<i", alt - 4 - START - pos)
    assert not compare(raw, caller, wrong)
    print("rejected alternative 10.0 placement", hex(alt))
    print("rejected one opcode and ten independent displacement corruptions")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    with tempfile.TemporaryDirectory(dir="work") as root:
        verify(*build(Path(root)))

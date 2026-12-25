"""Offline HCM visitor comparison. Run from repository root, without -O."""
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP
from capstone.x86 import X86_OP_IMM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from elf_index import unwind_index
from fde_extents import eh_frame_records

if not __debug__:
    raise RuntimeError("checks require assertions")
HERE = Path(__file__).parent
TARGET = 0x44ebe70
PEER = 0x44e6df0
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
digest = lambda b: hashlib.sha256(b).hexdigest()


def run(*args):
    return subprocess.check_output(args, text=True)


def build(tmp):
    deps = tmp / "debug/deps"
    log = run("cargo", "+1.95.0", "test", "--offline", "--locked", "-j2",
              "--manifest-path", "src/node115-locus-scalar-root/Cargo.toml",
              "--target-dir", tmp)
    assert "6 passed; 0 failed" in log
    print(*sorted(line for line in log.splitlines() if line.endswith(" ... ok")), sep="\n")
    rust = ["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3",
            "-Coverflow-checks=true", "-Csymbol-mangling-version=v0", "-Ccodegen-units=1"]
    print(run("rustc", "+1.95.0", "-V").strip())
    model = HERE.parent / "RE-002-node115-elf-root-enums/root.rs"
    print("root.rs", digest(model.read_bytes()))
    run(*rust, model, "--out-dir", tmp)
    flags = [*rust, HERE / "visitor.rs", "--extern", f"root={tmp}/libroot.rlib",
             "-L", f"dependency={deps}"]
    for name in ("node115_locus_scalar_root", "node115_abci"):
        lib, = deps.glob(f"lib{name}-*.rlib")
        flags.extend(["--extern", f"{name}={lib}"])
    run(*flags, "--test", "-o", tmp / "test")
    assert "1 passed; 0 failed" in run(tmp / "test")
    print("compact_to_slot ok: 3 tags x (leaf, empty, vacant, occupied)")
    objects = []
    for i in range(2):
        path = tmp / f"visitor{i}.o"
        run(*flags, "--crate-type=lib", "--emit=obj", "-o", path)
        objects.append(path.read_bytes())
    assert objects[0] == objects[1]
    print("two identical objects", digest(objects[0]))
    return ELFFile(io.BytesIO(objects[0]))


def fields(obj, locations):
    sec = obj.get_section_by_name(".text.visit_hcm")
    syms = obj.get_section_by_name(".symtab")
    symbol, = syms.get_symbol_by_name("visit_hcm")
    body = sec.data()
    assert symbol["st_size"] == len(body) == 324 and symbol["st_value"] == 0
    print("visit_hcm.o", body.hex())
    result = {}
    for rel in obj.get_section_by_name(".rela.text.visit_hcm").iter_relocations():
        sym = syms.get_symbol(rel["r_info_sym"])
        name = sym.name or obj.get_section(sym["st_shndx"]).name
        if "4rooty" in name and name.endswith("5Visit8children"):
            role = "constructor"
        elif "4rooty" in name and name.endswith("5Visit5visit"):
            role = "writer"
        elif "drop_in_place" in name and "6Option" in name and "4Node" in name:
            role = "drop"
        else:
            assert name == "_Unwind_Resume"
            role = "resume"
        off, kind, add = rel["r_offset"], rel["r_info_type"], rel["r_addend"]
        assert kind == (9 if role in ("constructor", "writer") else 4) and add == -4
        assert body[off:off+4] == bytes(4)
        # Compare field values separately. Never modify either instruction stream.
        value = locations[role] + add - (TARGET + off)
        result[off] = (role, struct.pack("<i", value))
        print(f"+{off:#x} type={kind} A={add} {name} {role}={locations[role]:#x} predicts={value:#x}")
    assert [v[0] for v in result.values()] == ["constructor", "drop"] * 3 + ["writer", "resume"]
    return body, result


def main(tmp):
    data = Path("artifacts/node/115/hl-node").read_bytes()
    assert digest(data) == SHA
    print("node115", SHA)
    elf = ELFFile(io.BytesIO(data))
    sections, header = unwind_index(data)
    _, records = eh_frame_records(data, sections)
    index = {(r["start"], r["fde"]) for r in header}
    bounds = {r["start"]: r for r in records if (r["start"], r["fde"]) in index}
    windows = {x["start"]: x for x in json.loads(Path("research/byte-windows/fp-abci.json").read_bytes())["windows"]}
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True

    def read(va):
        row, reg = bounds[va], windows[va]
        assert row["end"] == reg["end"]
        n = row["end"] - va
        offset, = elf.address_offsets(va, n)
        raw = data[offset:offset+n]
        assert digest(raw) == reg["target_body_sha256"]
        print(f'{reg["id"]} FDE {row["fde"]:#x} [{va:#x},{va+n:#x}) {digest(raw)}')
        return raw

    rela = elf.get_section_by_name(".rela.dyn").data()
    relative = {slot: value for slot, typ, value in struct.iter_unpack("<QQq", rela) if typ == 8}
    got = elf.get_section_by_name(".got")
    slots = {k: v for k, v in relative.items() if got["sh_addr"] <= k < got["sh_addr"] + got["sh_size"]}
    for addr in (0x6479550, 0x6493ff0):
        assert (relative[addr], relative[addr+8]) == (TARGET, 0x44ebfc0)
        print(f"RELATIVE pair @{addr:#x} -> {TARGET:#x}, {relative[addr+8]:#x}")

    # This five-way peer is disjoint from the entire held-out three-way visitor.
    calls = []
    for ins in md.disasm(read(PEER), PEER):
        if ins.mnemonic != "call":
            continue
        op = ins.operands[0]
        if op.type == X86_OP_IMM:
            dest = op.imm
        else:
            assert op.mem.base == X86_REG_RIP
            dest = ins.address + ins.size + op.mem.disp
            assert dest in slots
        calls.append(dest)
        print(f"peer {ins.address:x} {ins.bytes.hex()} call {dest:#x}")
    assert len(calls) == 12 and calls[:10] == calls[:2] * 5
    ctor, drop, writer, resume = calls[:2] + calls[-2:]
    assert (slots[ctor], drop, slots[writer]) == (0x14196d0, 0x41c70d0, 0x14199b0)
    for addr in (slots[ctor], drop, slots[writer]):
        read(addr)
    plt = elf.get_section_by_name(".plt")
    dyn = elf.get_section_by_name(".dynsym")
    pos, = [i for i, r in enumerate(elf.get_section_by_name(".rela.plt").iter_relocations())
            if dyn.get_symbol(r["r_info_sym"]).name == "_Unwind_Resume"]
    assert resume == plt["sh_addr"] + (pos+1)*16
    locations = dict(constructor=ctor, drop=drop, writer=writer, resume=resume)
    body, predictions = fields(build(tmp), locations)
    raw = read(TARGET)
    insns = list(md.disasm(raw, TARGET))
    starts = {i.address for i in insns}
    assert sum(i.size for i in insns) == len(raw)
    for i in insns:
        if i.group(CS_GRP_JUMP):
            assert i.operands[0].type == X86_OP_IMM and i.operands[0].imm in starts
        if i.group(CS_GRP_JUMP) or i.mnemonic in ("call", "ret") or "[rsp]," in i.op_str:
            print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
    assert [i.address + i.size - TARGET - 4 for i in insns if i.mnemonic == "call"] == list(predictions)
    source = windows[TARGET]["source"]
    old = Path(source["path"]).read_bytes()[source["offset"]:source["offset"]+len(raw)]
    assert digest(old) == source["body_sha256"]
    diffs = lambda x: [i for i, (a, b) in enumerate(zip(x, raw)) if a != b]
    print("registered differences", diffs(old))
    assert len(diffs(old)) == 28 and len(diffs(body)) == 32

    def compare(sample, fields):
        expected = {p+j: b for p, (_, word) in fields.items() for j, b in enumerate(word)}
        assert len(expected) == 32 and len(sample) == len(body)
        return [i for i, b in enumerate(sample) if b != expected.get(i, body[i])]

    assert not compare(raw, predictions)
    wrong = next(s for s in sorted(slots) if slots[s] == slots[writer] and s != writer)
    alt = dict(predictions)
    off, = [p for p, (role, _) in alt.items() if role == "writer"]
    alt[off] = ("writer", struct.pack("<i", wrong - (TARGET + off + 4)))
    assert compare(raw, alt) == [off]
    print(f"reject same-helper GOT {wrong:#x} at +{off:#x}")
    # Corrupt a fixture copy of the first branch condition.
    bad = bytearray(raw)
    assert bad[10] == 0x74
    bad[10] ^= 1
    assert compare(bad, predictions) == [10]
    print("reject inverted je +0xa")
    print("324 bytes: object 292, registered 296, predicted 324 (292 fixed + 32 RELA), masks 0")


with tempfile.TemporaryDirectory(dir="work") as directory:
    main(Path(directory))

"""Static RE-002 registry callers. Run from the checkout root."""
import csv
import hashlib
import json
import re
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
COMMIT = "59807616e1fa2540724bfbac14d7976d7e4a3860"
BUILDER = 0x5c18c60
VTABLE = 0x64c0020
RUST = ["rustc", "+1.95.0"]


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def one(items):
    item, = items
    return item


def prior(name):
    return json.loads((ITEMS / name).read_text())


def check_inputs(b):
    require(sha(b) == DIGEST, "wrong node")
    inv = prior("RE-002-node115-vendor-inventory/inventory.json")
    files = one(x for x in inv["forks"] if x["directory"] == "revm-precompile")
    facts = prior("RE-002-build-provenance/provenance-115.json")["facts"]
    ev = one(x for x in facts if x.get("key") == "crate.z_forks_dir"
             and x["value"] == "revm-precompile")["evidence"]
    paths = list(re.finditer(rb"z_forks/revm-precompile/([a-z0-9_/]+\.rs)", b))
    require(len(paths) == ev["occurrences"] == 12 and
            paths[0].start() == int(ev["file_offset"], 16) and
            sorted(m[1].decode() for m in paths) == sorted(files["source_files"]), "paths")
    print("RE-002 #115", DIGEST, "fork paths", len(paths), ev["file_offset"])
    print("capstone", capstone.__version__, "pyelftools", elftools.__version__)
    print(subprocess.check_output(RUST + ["-V"], text=True).strip())
    require(COMMIT in subprocess.check_output(RUST + ["-Vv"], text=True), "rustc")
    report = prior("RE-002-node115-revm-precompiles-link/linked-comparison.json")
    for lock, digest in report["locks"].items():
        require(sha((ITEMS / lock).read_bytes()) == digest, lock)
    require(report["target_sha256"] == DIGEST, "prior target")


def build(out):
    root = subprocess.check_output(RUST + ["--print", "sysroot"], text=True).strip()
    subprocess.run(RUST + ["--crate-type", "lib", "-O", "--emit=obj",
                   "--remap-path-prefix", root + "/lib/rustlib/src/rust=/rustc/" + COMMIT,
                   str(HERE / "registry.rs"), "-o", str(out)], check=True)


def relocs(obj, section):
    rel = obj.get_section_by_name(".rela" + section.name)
    symbols = obj.get_section(rel["sh_link"])
    for r in rel.iter_relocations():
        sym = symbols.get_symbol(r["r_info_sym"])
        idx = sym["st_shndx"]
        target = obj.get_section(idx) if isinstance(idx, int) else None
        yield (r["r_offset"], r["r_info_type"], r["r_addend"] + sym["st_value"],
               sym.name, target)


def compare(candidate, target):
    require(candidate == target, "linked bytes differ")


def replay(node, obj, b):
    text = node.get_section_by_name(".text")
    data = node.get_section_by_name(".data.rel.ro")
    rela = node.get_section_by_name(".rela.dyn")
    slots = {a: v for a, t, v in struct.iter_unpack("<QQq", rela.data()) if t == 8}

    def read(section, va, size):
        offset = va - section["sh_addr"]
        require(0 <= offset <= section["sh_size"] - size, section.name)
        start = section["sh_offset"] + offset
        return b[start:start + size]

    def body(va):
        row = fdes[va]
        p = int(row["fde_va"], 16)
        raw = read(node.get_section_by_name(".eh_frame"), p, 16)
        _, cie, delta, size = struct.unpack("<IIiI", raw)
        require(p + 4 - cie == int(row["cie_va"], 16) and p + 8 + delta == va
                and size == int(row["size"]) == int(row["end_va"], 16) - va, "FDE")
        return read(text, va, size)

    with open("work/index/node-115-fde.tsv") as f:
        fdes = {int(x["start_va"], 16): x for x in csv.DictReader(f, delimiter="\t")}
    linked = (ITEMS / "RE-002-node115-revm-precompiles-link/linked-code.bin").read_bytes()
    require(b"".join(body(a) for a in (0x5c17bd0, 0x5c184e0, BUILDER)) == linked,
            "prior registry link")
    print("prior registry bytes", len(linked), "builder", hex(BUILDER), len(body(BUILDER)))
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True

    def decode(va):
        code = body(va)
        ins = list(md.disasm(code, va))
        require(sum(i.size for i in ins) == len(code), "partial decode")
        return {i.address - va: i for i in ins}

    def rip(i):
        m = i.operands[-1].mem
        require(m.base == capstone.x86.X86_REG_RIP, "RIP operand")
        return i.address + i.size + m.disp

    adapter = decode(0x5bee318)
    require(adapter[0x2d].mnemonic == "lea" and rip(adapter[0x2d]) == VTABLE, "adapter")
    vt = one(s for s in obj.iter_sections() if s.name.startswith(".data.rel.ro")
             and s["sh_size"] == 40)
    require(vt.data() == read(data, VTABLE, 40), "vtable layout")
    methods = list(relocs(obj, vt))
    require([(o, t, a) for o, t, a, _, _ in methods] == [(24, 1, 0), (32, 1, 0)], "methods")
    got = one(k for k, v in slots.items() if v == 0x1680c10)
    require(len(body(slots[got])) == 25, "unwrap helper")
    print("adapter LEA", hex(adapter[0x2d].address), "vtable", hex(VTABLE),
          "unwrap GOT", hex(got), "->", hex(slots[got]))
    output = bytearray()
    for off, _, _, _, section in methods:
        role = "vtable.shim" if off == 24 else "call_once_force"
        va = slots[VTABLE + off]
        require(role in section.name and va == {24: 0x5bee490, 32: 0x5bee230}[off], role)
        target = body(va)
        buf = bytearray(section.data())
        require(len(buf) == len(target) == 112, "extent")
        print(role, hex(va), "object section", sha(buf),
              "initial differences", sum(x != y for x, y in zip(buf, target)))
        fields = list(relocs(obj, section))
        require([(o, t, a) for o, t, a, _, _ in fields] ==
                [(36, 4, -4), (102, 2, -4), (108, 9, -4)], "relocation shape")
        for pos, kind, addend, name, dest in fields:
            if kind == 4:
                require("16init_precompiles" in dest.name, "callee")
                address = BUILDER
            elif kind == 9:
                require(name.endswith("13unwrap_failed"), name)
                address = got
            else:
                loc = dest.data()
                x, t, start, _, strings = one(relocs(obj, dest))
                length, line, col = struct.unpack_from("<QII", loc, 8)
                path = strings.data()[start:start + length]
                require((x, t, line, col) == (0, 1, 219, 49) and
                        path.endswith(b"/library/std/src/sync/once.rs"), "location")
                locations = [k for k, v in slots.items()
                              if b[v:v + length] == path and
                              read(data, k, 24) == loc]
                neighbor = decode(0x5bee2a0)
                location = address = rip(neighbor[0x26])
                require(address in locations and rip(neighbor[0x2d]) == got, "neighbor")
                print("  matching panic records", len(locations), "selected by 0x5bee2c6")
            require(buf[pos:pos + 4] == bytes(4), "nonzero placeholder")
            struct.pack_into("<i", buf, pos, address + addend - va - pos)
            print(" ", hex(pos), kind, hex(address), buf[pos:pos + 4].hex())
        compare(buf, target)
        ins = decode(va)
        branches = [(k, i.mnemonic) for k, i in ins.items()
                    if i.group(capstone.CS_GRP_JUMP) or i.mnemonic in ("ret", "call")]
        require(branches == [(25, "je"), (35, "call"), (98, "ret"), (106, "call")]
                and ins[25].operands[0].imm == va + 99
                and ins[35].operands[0].imm == BUILDER and rip(ins[99]) == location
                and rip(ins[106]) == got, "CFG")
        print(" matched", len(buf), sha(buf), "CFG", branches)
        for index in (25 + 1, 36, 108):
            bad = bytearray(target)
            bad[index] ^= 1
            try:
                compare(buf, bad)
            except ValueError:
                print(" rejected target bit flip at", hex(va + index))
            else:
                raise ValueError("corruption accepted")
        output.extend(buf)
    return output


with tempfile.TemporaryDirectory(dir="work") as tmp:
    objpath = Path(tmp) / "registry.o"
    nodepath = Path("artifacts/node/115/hl-node")
    binary = nodepath.read_bytes()
    check_inputs(binary)
    build(objpath)
    with nodepath.open("rb") as n, objpath.open("rb") as o:
        result = replay(ELFFile(n), ELFFile(o), binary)
    print("linked", len(result), sha(result))
    compare(result, (HERE / "linked-code.bin").read_bytes())

"""Offline RE-002 #3929 response parser comparison. Run from repository root."""
import csv
import hashlib
import json
import struct
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

def _strict_object_pairs_262_2234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



if not __debug__:
    raise RuntimeError("assertions required")

pins = {
    "1.9.4": "0fcc0b4a115bf80b728eb8ea024ad5bd707b615bfed49e0665b6e0f86fd082d9",
    "1.10.1": "6dbf3de79e51f3d586ab4cb9d5c3e2c14aa28ed23d180cf89b4df0454a69cc87",
}
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
response = 0x2e57c60
caller = 0x2e77b10
direct = {"parse_code": 0x2e564b0, "parse_headers_iter_uninit": 0x2e567b0,
          "parse_reason": 0x2e56540}
panic = {"add": 0x1681da0, "sub": 0x1681e40}
sha = lambda b: hashlib.sha256(b).hexdigest()
node = Path("artifacts/node/115/hl-node")
raw = node.read_bytes()
assert sha(raw) == digest
print("RE-002 #3929 node115", digest)
print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip(),
      "capstone", capstone.__version__, "pyelftools", elftools.__version__)
with node.open("rb") as f:
    elf = ELFFile(f)
    sections = [(s["sh_addr"], s["sh_size"], s["sh_offset"]) for s in elf.iter_sections()
                if s["sh_flags"] & 2 and s["sh_type"] != "SHT_NOBITS"]
    relative = {a: v for a, t, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
                if t == 8}


def read(a, n):
    off, = [o+a-v for v, size, o in sections if v <= a and a+n <= v+size]
    return raw[off:off+n]


def location(a, record):
    n, line, col = struct.unpack_from("<QII", record, 8)
    return read(relative[a], n), line, col


md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
wanted = {caller, response, *direct.values(), *panic.values()}
bodies = {}
with open("work/index/node-115-fde.tsv") as f:
    for row in csv.DictReader(f, delimiter="\t"):
        a = int(row["start_va"], 16)
        if a not in wanted:
            continue
        p = int(row["fde_va"], 16)
        cie, delta, size = struct.unpack("<IiI", read(p+4, 12))
        assert p+4-cie == int(row["cie_va"], 16)
        assert p+8+delta == a and a+size == int(row["end_va"], 16)
        bodies[a] = read(a, size)
        print("FDE", hex(p), hex(a), size)
assert bodies.keys() == wanted
windows = {w["start"]: w for w in json.load(open("research/catalogue/byte-coverage.json"), object_pairs_hook=_strict_object_pairs_262_2234)["windows"]
           if w["target"] == "node115" and w["start"] in {response, *direct.values()}}
for name, a in dict(direct, Response36=response).items():
    assert name in windows[a]["label"] and sha(bodies[a]) == windows[a]["target_body_sha256"]


def decode(a):
    ins = {i.address: i for i in md.disasm(bodies[a], a)}
    assert sum(i.size for i in ins.values()) == len(bodies[a])
    return ins


def rip(i):
    assert i.operands[-1].mem.base == capstone.x86.X86_REG_RIP
    return i.address+i.size+i.disp


outer = decode(caller)
inner = decode(response)
for site, expected in [(0x2e77b88, 0x6459950), (0x2e77c26, 0x62070d)]:
    assert outer[site].mnemonic == "lea" and rip(outer[site]) == expected
role = location(0x6459950, read(0x6459950, 24))
assert role == (b"z_forks/hyper-fork/src/proto/h1/role.rs", 1127, 17)
assert read(0x62070d, 14) == b"Response.parse"
print("caller", role, "Response.parse")
for site, ins in outer.items():
    if 0x2e77d95 <= site <= 0x2e77dd5:
        print(hex(site), ins.mnemonic, ins.op_str)
assert outer[0x2e77d95].op_str == "qword ptr [rsp], 0x64"
assert outer[0x2e77dc0].mnemonic == "call" and outer[0x2e77dc0].operands[0].imm == response
assert inner[0x2e57c6c].op_str == "rax, qword ptr [rsp + 0x80]"
for a in (0x2e77dd0, 0x2e77dd5):
    assert outer[a].operands[0].imm in outer
for i in inner.values():
    if i.group(capstone.CS_GRP_JUMP):
        assert i.operands[0].imm in inner
for op, a in panic.items():
    ins = decode(a)
    msg = b"attempt to " + (b"subtract" if op == "sub" else b"add") + b" with overflow"
    assert read(rip(ins[a+7]), len(msg)) == msg
    assert relative[rip(ins[a+19])] == 0x1680e80
    print(hex(a), msg.decode(), "shared call 0x1680e80")


def compare(obj, version):
    sym = obj.get_section_by_name(".symtab")

    def section(r):
        return obj.get_section(sym.get_symbol(r["r_info_sym"])["st_shndx"])

    s, = [s for s in obj.iter_sections() if s.name.startswith(".text._ZN8httparse8Response36parse_with_config_and_uninit_headers")]
    ref, target = s.data(), bodies[response]
    assert len(ref) == len(target) == 1199
    mask = set()
    matches = []
    called = set()
    for r in obj.get_section_by_name(".rela"+s.name).iter_relocations():
        off, kind = r["r_offset"], r["r_info_type"]
        assert r["r_addend"] == -4
        mask.update(range(off, off+4))
        site = response+off-({4: 1, 2: 3, 9: 2}[kind])
        i = inner[site]
        assert site+i.size == response+off+4
        if kind == 4:
            name, = [k for k in direct if k in section(r).name]
            assert i.mnemonic == "call" and i.operands[0].imm == direct[name]
            called.add(name)
            print(hex(site), name, hex(direct[name]))
        elif kind == 9:
            symbol = sym.get_symbol(r["r_info_sym"]).name
            op, = [k for k in panic if "panic_const_"+k+"_overflow" in symbol]
            assert i.mnemonic == "call" and relative[rip(i)] == panic[op]
            print(hex(site), op, hex(rip(i)), hex(panic[op]))
        else:
            assert i.mnemonic == "lea"
            data = section(r)
            ptr, = obj.get_section_by_name(".rela"+data.name).iter_relocations()
            assert ptr["r_info_type"] == 1 and ptr["r_offset"] == 0
            _, n, line, col = struct.unpack("<QQII", data.data())
            start = ptr["r_addend"]
            expected = (section(ptr).data()[start:start+n], line, col)
            addr = rip(i)
            record = read(addr, 24)
            actual = location(addr, record)
            print(hex(site), hex(addr), actual[0].decode().split("httparse/")[-1],
                  actual[1:], "reference", expected[1:])
            matches.append(actual == expected)
            if version == "1.9.4" and len(matches) == 1:
                damaged = bytearray(record)
                damaged[16] ^= 1
                assert actual == expected and location(addr, damaged) != expected
                print("control rejected modified Location line, code unchanged")
    differences = {j for j, (x, y) in enumerate(zip(ref, target)) if x != y}
    assert called == direct.keys() and differences <= mask and len(mask) == 44
    assert matches == [version == "1.9.4"]*4
    print(version, "raw differences", len(differences), "outside 44 relocation bytes",
          len(differences-mask), "exact locations", sum(matches), "/ 4")
    return ref


refs = []
for version, checksum in pins.items():
    name = "httparse-"+version
    archive = Path(sys.argv[1])/(name+".crate")
    assert sha(archive.read_bytes()) == checksum
    print(name, checksum)
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        with tarfile.open(archive) as tar:
            tar.extractall(tmp, filter="data")
        root = Path(tmp)/name
        subprocess.run(["rustc", "+1.95.0", "--edition=2018", "--crate-type=lib",
                        "--crate-name=httparse", "--emit=obj", "-Copt-level=3",
                        "-Coverflow-checks=yes", "--cfg", "httparse_simd",
                        "--cfg", 'feature="std"', "--remap-path-prefix",
                        str(root)+"=/home/ubuntu/hl/code_Mainnet/z_vendor/httparse",
                        str(root/"src/lib.rs"), "-o", tmp+"/ref.o"], check=True)
        with open(tmp+"/ref.o", "rb") as f:
            refs.append(compare(ELFFile(f), version))
assert refs[0] == refs[1]
print("identical unlinked response code", sha(refs[0]))

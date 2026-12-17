"""Replay RE-002 log4rs policy construction against the authenticated #115 ELF."""
import csv
import hashlib
import json
import re
import struct
import subprocess
import tarfile
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
HERE = Path(__file__).resolve().parent
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CRATE = "0816135ae15bd0391cf284eab37e6e3ee0a6ee63d2ceeb659862bd8d0a984ca6"
digest = lambda data: hashlib.sha256(data).hexdigest()
print("RE-002 #3929 node #115", SHA, "capstone", cs.__version__, "elftools", elftools.__version__)
archive = Path("work/log4rs-1.3.0.crate")
assert digest(archive.read_bytes()) == CRATE
print(archive.name, CRATE)
with tarfile.open(archive) as tar:
    def source(name):
        return tar.extractfile("log4rs-1.3.0/src/append/rolling_file/" + name).read().decode()

    size = source("policy/compound/trigger/size.rs")
    roller = source("policy/compound/roll/fixed_window.rs")
    length = source("mod.rs")


def item(text, start, indent=""):
    pos = text.index(start)
    return text[pos:text.index("\n" + indent + "}", pos) + len(indent) + 2]


probe = (HERE / "probe.rs").read_text() + "\n".join([
    "#[derive(Debug)]", item(size, "pub struct SizeTrigger {"),
    item(size, "impl Trigger for SizeTrigger {"),
    "impl LogFile {", item(length, "pub fn len_estimate(", "    "), "}",
    item(roller, "enum Compression {"), item(roller, "pub struct FixedWindowRoller {"),
])
rust = ["rustc", "+1.95.0"]
print(subprocess.check_output(rust + ["-V"]).decode().strip())
with tempfile.TemporaryDirectory(dir="work") as tmp:
    src = Path(tmp) / "probe.rs"
    src.write_text(probe)
    print("assembled probe sha256", digest(src.read_bytes()))
    flags = rust + ["--edition=2018", "-O", "-C", "overflow-checks=yes", "-Adead_code", str(src)]
    obj = src.with_suffix(".o")
    subprocess.run(flags + ["--crate-type=lib", "--emit=obj", "-o", obj], check=True)
    with obj.open("rb") as stream:
        elf = ELFFile(stream)
        methods = {}
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] == "STT_FUNC" and "SizeTrigger" in sym.name:
                for name in ("7trigger", "14is_pre_process"):
                    if name in sym.name:
                        section = elf.get_section(sym["st_shndx"])
                        assert sym["st_value"] == 0 and sym["st_size"] == section.data_size
                        assert not any(s["sh_type"] == "SHT_RELA" and s["sh_info"] == sym["st_shndx"]
                                       for s in elf.iter_sections())
                        methods[name] = section.data()
    print("compiled methods", {k: v.hex() for k, v in methods.items()})
    test = src.with_suffix("")
    subprocess.run(flags + ["--test", "--cfg", 'feature="gzip"', "-o", test], check=True)
    contrast = subprocess.run([test, "--nocapture"], capture_output=True, text=True)
    assert contrast.returncode == 101 and "assertion" in contrast.stderr
    assert "(40, 1, 32, 24, 28)" in contrast.stdout
    print("gzip variant rejected:", next(x for x in contrast.stdout.splitlines() if x.startswith("roller ")))
    subprocess.run(flags + ["--test", "-o", test], check=True)
    for line in subprocess.check_output([test, "--nocapture"], text=True).splitlines():
        if line.startswith(("roller ", "estimate ")):
            print(line)

node = Path("artifacts/node/115/hl-node")
raw = node.read_bytes()
assert digest(raw) == SHA
inventory = json.loads((HERE.parent / "RE-002-node115-vendor-inventory/inventory.json").read_text())
prov = json.loads((HERE.parent / "RE-002-build-provenance/provenance-115.json").read_text())
assert inventory["target"]["sha256"] == prov["sha256"] == SHA
entry, = [x for x in inventory["vendored"] if x["directory"] == "log4rs"]
fact, = [x for x in prov["facts"] if x["key"] == "crate.z_vendor_dir" and x["value"]["dir"] == "log4rs"]
paths = list(re.finditer(rb"z_vendor/log4rs/([^\0]+)\0", raw))
assert sorted(x[1].decode() for x in paths) == sorted(entry["source_files"])
assert len(paths) == fact["evidence"]["occurrences"] == 7
assert hex(paths[0].start()) == fact["evidence"]["file_offset"]
assert entry["version_in_path"] is fact["value"]["version_in_path"] is None
assert b"z_forks/log4rs/" not in raw
print("unversioned paths", *[hex(x.start()) for x in paths])

with node.open("rb") as stream:
    elf = ELFFile(stream)
    sections = {s.name: (s["sh_addr"], s["sh_offset"], s["sh_size"]) for s in elf.iter_sections()}


def read(section, va, n):
    start, offset, size = sections[section]
    assert 0 <= va - start <= size - n
    pos = offset + va - start
    return raw[pos:pos+n]


ra, _, rn = sections[".rela.dyn"]
rel = {a: v for a, t, v in struct.iter_unpack("<QQq", read(".rela.dyn", ra, rn)) if t == 8}
targets = {0x15a3b90, 0x156f680, 0x159d520, 0x159eac0, 0x159ecd0, 0x159ece0,
           0x4751320, 0x4751330, 0x473a740}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ins = {}
bodies = {}
with open("work/index/node-115-fde.tsv") as f:
    for row in csv.DictReader(f, delimiter="\t"):
        a = int(row["start_va"], 16)
        if a not in targets:
            continue
        end, fde, cie = [int(row[k], 16) for k in ("end_va", "fde_va", "cie_va")]
        # #115 .eh_frame uses signed PC-relative 32-bit initial locations.
        length_fde, back, disp, span = struct.unpack("<IIiI", read(".eh_frame", fde, 16))
        assert length_fde >= 12 and fde + 4 - back == cie
        assert fde + 8 + disp == a and a + span == end
        body = bodies[a] = read(".text", a, span)
        decoded = list(md.disasm(body, a))
        assert sum(i.size for i in decoded) == span
        ins.update((i.address, i) for i in decoded)
        print("FDE", hex(fde), hex(a), hex(end), span, digest(body))
assert bodies.keys() == targets


def rip(ip):
    i = ins[ip]
    mem = i.operands[-1].mem
    assert mem.base == cs.x86.X86_REG_RIP
    return ip + i.size + mem.disp


def table(ip, expected):
    va = rip(ip)
    words = []
    for j, value in enumerate(expected):
        addr = va + 8*j
        literal, = struct.unpack("<Q", read(".data.rel.ro", addr, 8))
        if value > 32:
            words.append(rel[addr])
        else:
            assert addr not in rel
            words.append(literal)
    assert words == expected
    print("LEA", hex(ip), "table", hex(va), *map(hex, words))


table(0x15a4a4c, [0, 8, 8, 0x159d520, 0x159ece0, 0x159ecd0])
table(0x15a4a5d, [0x15a8c70, 32, 8, 0x159eac0, 0x473a740])
table(0x15a4aa3, [0x15ad620, 32, 8, 0x15b4d00, 0x4751330, 0x4751320])
assert rel[rip(0x15a4a00)] == 0x6355830
for ip, label in [(0x159d534, b"SizeTrigger"), (0x159d551, b"limit"),
                  (0x159eb0d, b"FixedWindowRoller"), (0x159eb14, b"pattern"),
                  (0x159eb3d, b"compression"), (0x159eaff, b"base"), (0x159eaf1, b"count")]:
    assert read(".rodata", rip(ip), len(label)) == label
    print(hex(ip), hex(rip(ip)), label.decode())


# Reconstruct the formatter value arguments in reverse push order.
assert [ins[a].op_str for a in (0x159ead1, 0x159ead5, 0x159ead9)] == [
    "r10, [rdi + 0x20]", "r14, [rdi + 0x18]", "rcx, [rdi + 0x1c]"]
assert ins[0x159eadd].op_str == "qword ptr [rsp], rcx"
assert ins[0x159eaec].op_str == "r12, [rsp + 8]"
assert [i.op_str for a, i in ins.items() if 0x159eb29 <= a < 0x159eb4d and i.mnemonic == "push"] == [
    "r15", "r12", "5", "r13", "rbp", "r14", "4", "r11", "rbx", "r10", "0xb", "rax", "rax"]
assert ins[0x473a757].op_str == "ebp, dword ptr [rdi + 0x1c]"
assert ins[0x473a7d7].op_str == "eax, dword ptr [r14 + 0x18]"


def compare(trigger, pre):
    if trigger != methods["7trigger"] or pre != methods["14is_pre_process"]:
        raise ValueError("compiled trigger mismatch")


compare(bodies[0x159ece0], bodies[0x159ecd0])
bad = bytearray(bodies[0x159ece0])
assert bad[10:12] == b"\x0f\x97"
bad[11] = 0x93  # SETA -> SETAE
try:
    compare(bad, bodies[0x159ecd0])
except ValueError as e:
    print("corrupt SETAE rejected:", e)
else:
    raise AssertionError("accepted inclusive limit")

# Normal direct edges only. Calls fall through, indirect jumps and returns stop.
def reachable(start, end):
    pending = [start]
    seen = set()
    while pending:
        addr = pending.pop()
        if addr == end:
            return True
        if addr in seen:
            continue
        seen.add(addr)
        i = ins[addr]
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.x86.X86_OP_IMM:
            pending.append(i.operands[0].imm)
        if i.mnemonic not in ("jmp", "ret", "ud2", "int3"):
            pending.append(addr + i.size)
    return False


assert reachable(0x15a3b90, 0x15a49fb)
assert ins[0x15a4a15].operands[1].imm == 200 * 1024**2
assert ins[0x15a4ab4].operands[0].imm == 0x156f680
assert reachable(0x4751330, 0x4751397)
assert ins[0x4751366].mnemonic == "jne" and ins[0x4751366].operands[0].imm == 0x475139c
assert not reachable(0x475139c, 0x4751397)
for start, stop in [(0x15a49fb, 0x15a4ab9), (0x156f691, 0x156f6a1),
                    (0x4751320, 0x47513aa), (0x159ead1, 0x159eb29),
                    (0x159eb29, 0x159eb4d), (0x473a757, 0x473a762),
                    (0x473a7d7, 0x473a7db)]:
    for addr in sorted(a for a in ins if start <= a < stop):
        i = ins[addr]
        print(f"{addr:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
print("PASS two trigger methods 21/21 unmasked, three caller tables, strict 200 MiB")

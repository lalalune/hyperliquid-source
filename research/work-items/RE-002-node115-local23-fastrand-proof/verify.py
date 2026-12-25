"""Offline #115 identity check. Only the independently built host probe runs."""
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("requires assertions")
sha = lambda b: hashlib.sha256(b).hexdigest()
vendor = Path("src/node115-db/vendor")
packet = Path(__file__).parent
node = Path("artifacts/node/115/hl-node")
blob = node.read_bytes()
assert sha(blob) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", sha(blob))


def check_map():
    opcode = vendor / "revm-bytecode-41.0.0/src/opcode.rs"
    names = re.findall(r"^\s*0x[\da-fA-F]{2}\s*=>\s*(\w+)\s*=>", opcode.read_text(), re.M)
    assert len(names) == len(set(names)) and "PUSH32" in names
    crates = [
        ("fastrand", "2.5.0", "2018", []),
        ("siphasher", "1.0.4", "2018", []),
        ("phf_shared", "0.13.1", "2021", ["siphasher"]),
        ("phf_generator", "0.13.1", "2021", ["fastrand", "phf_shared"]),
    ]
    files = [opcode, vendor / "phf_macros-0.13.1/src/lib.rs"]
    for name, version, _, _ in crates:
        root = vendor / f"{name}-{version}"
        files.extend([root / "Cargo.toml", *sorted((root / "src").rglob("*.rs"))])
    stamp = sha(b"".join(str(p).encode() + b"\0" + bytes.fromhex(sha(p.read_bytes()))
                         for p in files))
    print("probe inputs", stamp)
    assert stamp == "f0c42beb50294474e9f042807a715d37dd1863e551f8935777304e998ec5adae"
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        out = Path(tmp)
        def compile_rs(src, edition, deps, *args):
            cmd = ["rustc", "+1.95.0", "--edition", edition, "-L", tmp, str(src), *args]
            for dep in deps:
                cmd.extend(["--extern", f"{dep}={out}/lib{dep}.rlib"])
            subprocess.run(cmd, env=dict(os.environ, TMPDIR=str(out.resolve())), check=True)

        for name, version, edition, deps in crates:
            compile_rs(vendor / f"{name}-{version}/src/lib.rs", edition, deps,
                       "--crate-name", name, "--crate-type", "rlib", "--out-dir", tmp)
        compile_rs(packet / "probe.rs", "2021", ["fastrand", "phf_shared", "phf_generator"],
                   "-o", str(out / "probe"))
        first, *rows = subprocess.check_output([out / "probe", *names], text=True).splitlines()
    draw, key, wrong, misses = first.split()
    assert draw == "1" and len(names) == 154
    pairs = b"".join(struct.pack("<II", *map(int, row.split())) for row in rows)
    assert len(rows) == (len(names) + 4) // 5
    mask = (1 << 64) - 1
    inc, mix = 0x2d358dccaa6c78a5, 0x8bb84b93962eacc9
    def predict(seed):
        word = (seed + int(draw) * inc) & mask
        t = word * (word ^ mix)
        return (t ^ (t >> 64)) & mask

    assert predict(1234567890) == int(key, 16) != predict(1234567891)
    print("opcode keys", len(names), "draw", draw, "key", key, "disps", len(rows), sha(pairs))
    assert predict(1234567891) == int(wrong, 16)
    print("seed bit flip", wrong, "wrong slots", misses, "rejected")
    for tag, data in [("increment", struct.pack("<Q", inc)), ("mix", struct.pack("<Q", mix)),
                      ("map key", struct.pack("<Q", int(key, 16))), ("disps", pairs),
                      ("PUSH32", b"PUSH32"), ("SELFDESTRUCT", b"SELFDESTRUCT")]:
        assert data not in blob, tag
        print("ELF count", tag, 0)


check_map()

# Read the actual PC-relative FDE fields and the dynamic relocation, using VAs.
with node.open("rb") as f:
    elf = ELFFile(f)
    assert elf["e_machine"] == "EM_X86_64" and elf.little_endian
    text = elf.get_section_by_name(".text")
    eh = elf.get_section_by_name(".eh_frame")
    rela = elf.get_section_by_name(".rela.dyn")
    assert rela["sh_entsize"] == 24
    records = list(struct.iter_unpack("<QQq", rela.data()))


def read(section, va, size):
    offset = va - section["sh_addr"]
    assert 0 <= offset <= section["sh_size"] - size
    pos = section["sh_offset"] + offset
    return blob[pos:pos + size]


md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def function(fde, start, length):
    delta, size = struct.unpack("<iI", read(eh, fde + 8, 8))
    assert (fde + 8 + delta, size) == (start, length)
    body = read(text, start, size)
    ins = {i.address: i for i in md.disasm(body, start)}
    assert sum(i.size for i in ins.values()) == size
    print(f"FDE {fde:#x} start={start:#x} size={size} sha256={sha(body)}")
    return body, ins


seed = 0x5cde590
body, callee = function(0x13d1ec8, seed, 376)
windows = json.loads(Path("research/byte-windows/dep-vendored-crates-01.json").read_bytes())
row, = [w for w in windows["windows"] if w["start"] == seed]
src = row["source"]
assert row["end"] == seed + len(body) and "RngSeedGenerator9next_seed" in row["label"]
assert src["path"] == "research/work-items/RE-002-node115-tokio-enter-guard-link/linked-code.bin"
linked = Path(src["path"]).read_bytes()[src["offset"]:src["offset"] + src["length"]]
assert sha(linked) == src["body_sha256"] and sha(body) == row["target_body_sha256"]
assert len(linked) == len(body)
diff = [i for i, (x, y) in enumerate(zip(body, linked)) if x != y]
assert not diff
print("linked", sha(linked), "unmasked differences", diff)
lea = callee[0x5cde67c]
msg = lea.address + lea.size + lea.disp
assert lea.mnemonic == "lea" and callee[0x5cde696].op_str == "esi, 0x28"
assert blob[msg:msg + 40] == b"RNG seed generator is internally corrupt"
assert callee[0x5cde6f5].operands[0].imm == 0x5cdd130
assert [i.op_str for i in callee.values() if i.mnemonic in ("shl", "shr")
        and 0x5cde5cf <= i.address < 0x5cde601] == [
            "ebx, 0x11", "edx, 0x10", "ebx, 7", "edx, 0x11", "ebp, 7", "esi, 0x10"]
print(f"expect={msg:#x} len=40 cleanup=0x5cdd130 shifts=17,16,7/17,7,16")
slot, = [addr for addr, info, addend in records if (info, addend) == (8, seed)]
assert slot == 0x64e1768
print(f"R_X86_64_RELATIVE {slot:#x} addend={seed:#x}")


def edge(ins, site, target):
    call = ins[site]
    assert call.bytes[:2] == b"\xff\x15" and call.size == 6
    assert site + 6 + call.disp == target


def seq(ins, addr, expected):
    for op in expected:
        i = ins[addr]
        assert i.mnemonic + " " + i.op_str == op, hex(addr)
        addr += i.size
    return addr


_, caller = function(0x105b320, 0x15d6fd0, 5239)
seq(caller, 0x15d7146, ["mov r14, 0xffffffffffffeed0"])
tail = ["shl eax, 5", "lea rdi, [rcx + rax]", "add rdi, 0x200"]
for start, flag, site, a, b, old, join in [
        (0x15d7409, 1, 0x15d7435, "ebx", "ebp", "r15d", 0x15d74b1),
        (0x15d75d4, 0, 0x15d7600, "ebp", "r12d", "r13d", 0x15d767d)]:
    assert seq(caller, start, [
        f"mov byte ptr fs:[r14 + 0x46], {flag}", "movzx eax, byte ptr [rsp + 0xa0]",
        "mov rcx, qword ptr [rsp + 0xa8]", "not al", "movzx eax, al", "and eax, 1"
    ] + tail) == site
    edge(caller, site, slot)
    seq(caller, site + 6, [
        f"mov {a}, eax", f"mov {b}, edx", "test byte ptr fs:[r14 + 0x38], 1",
        f"je {join - 0x5e:#x}", "mov ecx, dword ptr fs:[r14 + 0x3c]",
        f"mov {old}, dword ptr fs:[r14 + 0x40]", f"jmp {join:#x}"])
    seq(caller, join, ["mov dword ptr fs:[r14 + 0x38], 1",
                       f"mov dword ptr fs:[r14 + 0x3c], {a}",
                       f"mov dword ptr fs:[r14 + 0x40], {b}"])
    print(f"flag={flag} {site:#x} {caller[site].bytes.hex()} eax/edx via {a}/{b}"
          f" join={join:#x} fs:[r14+0x3c/0x40]")

_, peer = function(0xd753f4, 0x29af260, 351)
assert seq(peer, 0x29af291, ["movzx eax, byte ptr [r14]", "mov rcx, qword ptr [r14 + 8]",
                             "xor al, 1", "movzx eax, al"] + tail) == 0x29af2ac
edge(peer, 0x29af2ac, slot)
seq(peer, 0x29af2b2, ["mov esi, eax", "mov r12d, edx", "test byte ptr [r15 + 0x38], 1",
                      "je 0x29af2d2", "mov r13d, dword ptr [r15 + 0x3c]",
                      "mov eax, dword ptr [r15 + 0x40]", "jmp 0x29af32a"])
seq(peer, 0x29af32a, ["mov ecx, r13d", "or ecx, eax", "mov ebp, 1", "cmovne ebp, eax",
                      "mov dword ptr [r15 + 0x38], 1", "mov dword ptr [r15 + 0x3c], esi",
                      "mov dword ptr [r15 + 0x40], r12d"])
print("peer 0x29af2ac", peer[0x29af2ac].bytes.hex(), "eax/edx via esi/r12d [r15+0x3c/0x40]")

site = 0x15d7435
bad = bytearray(caller[site].bytes)
bad[2] ^= 8
mutant, = md.disasm(bytes(bad), site)
try:
    edge({site: mutant}, site, slot)
except AssertionError:
    print(f"corrupt disp32 {bad.hex()} -> {site + 6 + mutant.disp:#x} rejected")
else:
    raise AssertionError("accepted wrong slot")

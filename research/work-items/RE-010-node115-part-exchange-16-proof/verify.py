"""Offline #115 batch preflight evidence. Run from repository root."""
import hashlib
import io
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

assert __debug__, "assertions required"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
node = Path("artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(node).hexdigest() == SHA
elf = ELFFile(io.BytesIO(node))
print(SHA, "capstone", capstone.__version__, "pyelftools", elftools.__version__)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
callers = (0x2c5fa80, 0x55db650, 0x55dc2b0)
daily, search, bridge, fold = 0x3c0a180, 0x4554ae0, 0x3ddbac0, 0x3ebdf70
got, memcmp = 0x64e7e30, 0x64dfb50


def read(addr, n, section=".text"):
    sec = elf.get_section_by_name(section)
    off = addr - sec["sh_addr"]
    assert 0 <= off <= sec["sh_size"] - n
    start = sec["sh_offset"] + off
    return node[start:start+n]


def decode(body, start):
    ins = list(md.disasm(body, start))
    assert sum(i.size for i in ins) == len(body)
    return ins


def rip(i):
    return i.address + i.size + i.disp


bodies = {}
for line in Path("work/index/node-115-fde.tsv").read_text().splitlines()[1:]:
    start, end, size, _, fde, cie, *_ = line.split("\t")
    a = int(start, 16)
    if a not in (*callers, daily, search, bridge, fold):
        continue
    f = int(fde, 16)
    length, back, delta, n = struct.unpack("<IIiI", read(f, 16, ".eh_frame"))
    assert length >= 12 and f + 4 - back == int(cie, 16)
    assert f + 8 + delta == a and n == int(size) == int(end, 16) - a
    bodies[a] = read(a, n)
    print(f"FDE {f:x} {a:x}..{a+n:x} {n} B")

rela = elf.get_section_by_name(".rela.dyn")
slots = {r["r_offset"]: r for r in rela.iter_relocations() if r["r_offset"] in (got, memcmp)}
assert slots[got]["r_info_type"] == 8 and slots[got]["r_addend"] == daily
assert slots[memcmp]["r_info_type"] == 6
assert elf.get_section(rela["sh_link"]).get_symbol(slots[memcmp]["r_info_sym"]).name == "memcmp"
print(f"RELATIVE {got:x} -> {daily:x}, GLOB_DAT {memcmp:x} -> memcmp")
literals = {23: "outcome limit exceeded", 37: "question limit exceeded",
            40: "active outcome limit exceeded", 58: "limit exceeded",
            118: "active question limit exceeded", 152: "too many active outcomes for deployer"}


def inspect(a, body):
    x = decode(body, a)
    # Instruction indices agree across the three builds up through error forwarding.
    for j, k in {12:26, 22:29, 25:42, 28:45, 34:40, 36:53, 39:42, 55:118,
                 61:42, 64:42, 75:114, 113:151, 115:121, 117:45, 120:42,
                 129:156, 155:45, 170:45}.items():
        assert x[j].group(capstone.CS_GRP_JUMP) and x[j].operands[0].imm == x[k].address
    assert [i.mnemonic for i in x[:130] if i.group(capstone.CS_GRP_JUMP)] == [
        "jae", "jbe", "jmp", "jmp", "jbe", "jbe", "jmp", "jbe", "ja", "jae",
        "je", "jbe", "jb", "jmp", "jmp", "jne"]
    assert x[52].mnemonic == "ret"
    for j, s in literals.items():
        assert read(rip(x[j]), len(s), ".rodata") == s.encode()
        assert x[j + (2 if j == 152 else 1)].operands[-1].imm == len(s)
    assert read(rip(x[66]), 16, ".rodata") + read(rip(x[69]), 4, ".rodata") == bytes(20)
    assert x[105].mnemonic == "call" and x[105].operands[0].imm == bridge
    assert x[127].mnemonic == "call" and rip(x[127]) == got
    assert x[81].operands[0].mem.disp == x[109].operands[1].mem.disp
    for j, op in {9:"mov r14, qword ptr [rcx + 0x78]", 13:"mov r12, qword ptr [rcx + 0x70]",
                  14:"lea r15, [r12 + 1]", 21:"cmp r8, 0xf4240", 56:"lea r9, [r12*2 + 2]",
                  80:"mov rax, qword ptr [rsi + 0x278]", 112:"cmp rcx, r12",
                  114:"cmp r12, 0x65", 116:"mov word ptr [rbx], 0x158",
                  122:"lea r13, [rsi + 0xd8]", 126:"mov rcx, r15",
                  128:"cmp word ptr [rsp + 0x10], 0x1a2"}.items():
        assert x[j].mnemonic + " " + x[j].op_str == op, op
    return x


def show(i):
    print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")


reference = inspect(callers[0], bodies[callers[0]])
for a in callers:
    x = inspect(a, bodies[a])
    # Match state loads and arithmetic across siblings, excluding stack allocation/spills.
    for j in [*range(9,19), *range(20,23), 26, 27, *range(29,37), *range(42,45),
              *range(53,58), *range(60,66), 67, 68, 70, 71, 72, 73, 80, 82,
              *range(106,109), *range(110,117), 122, 124, 126, 128, 151, 153, 154]:
        if not x[j].group(capstone.CS_GRP_JUMP):
            assert x[j].bytes == reference[j].bytes, (hex(a), j)
    print(f"{a:x} count@{x[105].address:x} size@{x[114].address:x} daily@{x[127].address:x}")
    if a == callers[0]:
        for j in [*range(9, 45), *range(53, 76), 80, 81, 82, *range(105,130), *range(151,156), 170]:
            show(x[j])
    # Corrupt a decoded input field only, never rewrite either executable.
    bad = bytearray(bodies[a])
    bad[x[114].address - a + x[114].imm_offset] ^= 1
    try:
        inspect(a, bad)
    except AssertionError as e:
        assert str(e) == "cmp r12, 0x65"
        print("rejected size threshold 101 -> 100")
    else:
        raise AssertionError("accepted corrupt threshold")

for i in decode(bodies[bridge], bridge):
    if i.address == 0x3ddbb20:
        assert i.operands[0].imm == fold
        show(i)
for i in decode(bodies[fold], fold):
    if i.address in (0x3ebdfbb, 0x3ebdfd0) or 0x3ebdff2 <= i.address <= 0x3ebe032:
        show(i)


def extract(obj, sym):
    sec = obj.get_section(sym["st_shndx"])
    assert sym["st_value"] == 0 and sym["st_size"] == sec["sh_size"]
    data = sec.data()
    print(sym.name, len(data), "bytes", data.hex())
    rel = obj.get_section_by_name(".rela" + sec.name)
    fields = {}
    if rel:
        for r in rel.iter_relocations():
            target = obj.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"])
            name = target.name or obj.get_section(target["st_shndx"]).name
            off, kind, add = r["r_offset"], r["r_info_type"], r["r_addend"]
            print(f"  RELA +{off:x} type={kind} {name} {add:+}")
            assert add == -4 and kind in (2, 4, 9, 41)
            fields[off] = kind, name, target
    return data, fields


def compare(obj, sym, addr, expected):
    data, fields = extract(obj, sym)
    raw = bodies[addr]
    assert len(data) == len(raw)
    differences = {j for j, (b, t) in enumerate(zip(data, raw)) if b != t}
    mask = {off + j for off in fields for j in range(4)}
    print(f"{addr:x} raw {len(data)-len(differences)}/{len(data)} diff offsets",
          " ".join(hex(i) for i in sorted(differences)), "outside RELA", len(differences-mask))
    assert not differences-mask and len(data)-len(differences) == expected
    for off, (kind, name, target) in fields.items():
        dest = addr + off + 4 + struct.unpack_from("<i", raw, off)[0]
        if kind == 2:
            s = obj.get_section(target["st_shndx"]).data()[target["st_value"]:]
            assert s.startswith(b"too many outcomes") and s == read(dest, len(s), ".rodata")
        elif kind == 4:
            assert "binary_search_by" in name and dest == search
        else:
            assert name == "memcmp" and dest == memcmp
        print(f"  +{off:x} -> {dest:x}")
    return fields


version = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
print(version)
assert version.startswith("rustc 1.95.0 ")
with tempfile.TemporaryDirectory(dir="work") as tmp:
    args = ["--example", "batch", "--offline", "--locked", "-j2", "--release", "--target-dir", tmp,
            "--manifest-path", "src/node115-exchange-outcome-deploy-limit/Cargo.toml", "-q"]
    def cargo(action, *flags):
        return subprocess.check_output(["cargo", "+1.95.0", action, *args, "--", *flags], text=True)

    result = cargo("test", "--test-threads=1")
    assert "5 passed; 0 failed" in result
    print(result.split("; finished in")[0].strip())
    cargo("rustc", "-C", "save-temps")
    funcs = {}
    for path in Path(tmp, "release/examples").glob("batch-*batch*.rcgu.o"):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"]:
                funcs[sym.name] = obj, sym
    batch, = [k for k in funcs if "check_batch" in k]
    obj, sym = funcs[batch]
    data, fields = extract(obj, sym)
    strings = set()
    calls = []
    for kind, name, target in fields.values():
        if kind == 2:
            strings.add(obj.get_section(target["st_shndx"]).data()[target["st_value"]:].decode())
        else:
            assert kind == 4
            calls.append(name.removeprefix(".text."))
    assert strings == set(literals.values())
    count, check = calls
    assert "5count" in count and "check_deploy_limits" in check
    extract(*funcs[count])
    rels = compare(*funcs[check], daily, 461)
    assert set(rels) == {0x35, 0xe3, 0x141, 0x1b3}
    assert len(compare(*funcs[rels[0x141][1]], search, 435)) == 5

"""Run at checkout root. Only the locally built Rust probe is executed."""
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
from subprocess import run
from tempfile import TemporaryDirectory

import capstone
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("requires Python assertions")

packet = Path(__file__).resolve().parent
source = Path("src/node115-byte-prefix-step-projection/lib.rs")
target = Path("artifacts/node/115/hl-node")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
if not (sha256(target.read_bytes()).hexdigest() == digest):
    raise AssertionError()
print("RE-001 #3906 node115", digest, "capstone", capstone.__version__)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
with target.open("rb") as stream:
    elf = ELFFile(stream)
    sections = [elf.get_section_by_name(n) for n in (".eh_frame", ".text", ".rodata")]

    def read(va, size):
        for section in sections:
            offset = va - section["sh_addr"]
            if 0 <= offset <= section["sh_size"] - size:
                stream.seek(section["sh_offset"] + offset)
                return stream.read(size)
        raise ValueError(hex(va))

    def decode(va, data):
        return {i.address: i for i in md.disasm(data, va)}

    def body(fde, start, end):
        length, delta, rel, size = unpack_from("<IIiI", read(fde, 16))
        cie = fde + 4 - delta
        if not (cie == 0xca6ed8 and read(cie, 17).hex() == "1400000000000000017a5200017810011b"):
            raise AssertionError()
        if not (length >= 12 and (fde + 8 + rel, start + size) == (start, end)):
            raise AssertionError()
        raw = read(start, size)
        ins = decode(start, raw)
        if not (sum(i.size for i in ins.values()) == size):
            raise AssertionError()
        print(f"FDE {fde:x} [{start:x},{end:x}) {len(ins)} instructions", sha256(raw).hexdigest())
        return ins

    caller = body(0xf71390, 0x534f7a0, 0x5350b9a)
    leaf = body(0xf7dfbc, 0x5434bb0, 0x5434c2f)
    for i in leaf.values():
        if i.mnemonic.startswith("j"):
            if not (i.operands[0].imm in leaf):
                raise AssertionError()
    calls = [a for a, i in caller.items() if i.mnemonic == "call" and i.op_str == "0x5434bb0"]
    if not (calls == [0x534f9b1, 0x534fb6b, 0x534ff57, 0x5350475]):
        raise AssertionError()

    def block(ins, start, end):
        while start < end:
            i = ins[start]
            print(f"{start:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
            start += i.size
        if not (start == end):
            raise AssertionError()

    block(caller, 0x534f7ac, 0x534f7e2)
    lea = caller[0x534f7d2]
    table = lea.address + lea.size + lea.disp
    if not (table == 0x920b04):
        raise AssertionError()
    cases = []
    for index in (18, 40, 79, 113):
        entry = read(table + index * 4, 4)
        site = table + unpack_from("<i", entry)[0]
        if not (site + 6 in calls):
            raise AssertionError()
        if not (caller[site].op_str == "rdi, rsp" and caller[site+3].op_str == "rsi, r14"):
            raise AssertionError()
        if not (caller[site+15].op_str == "0x535048c"):
            raise AssertionError()
        branch = caller[site + 15]
        store = caller[branch.address + branch.size]
        if not (store.op_str.startswith("qword ptr [rbx], ")):
            raise AssertionError()
        cases.append(f"{index}={store.operands[1].imm}")
        print(f"selector {index} entry {entry.hex()} -> {site:x}")
        block(caller, site, store.address + store.size + 5)
    if not (len(set(c.split('=')[1] for c in cases)) == 4):
        raise AssertionError()
    block(caller, 0x535048c, 0x53504a9)
    block(caller, 0x5350b42, 0x5350b52)
    block(leaf, 0x5434bb0, 0x5434c2f)

    def empty_pair(ins):
        if not (ins[0x5434bb7].op_str == "0x5434bda"):
            raise AssertionError()
        if not (ins[0x5434bdc].op_str == "0x5434c1a"):
            raise AssertionError()
        return [ins[a].op_str for a in (0x5434c1c, 0x5434c1f)] == [
            "byte ptr [rdi + 1], dl", "byte ptr [rdi + 2], sil"]

    if not (empty_pair(leaf)):
        raise AssertionError()
    bad = bytearray(read(0x5434bb0, 127))
    bad[0x5434c21 - 0x5434bb0] ^= 0x20
    changed = decode(0x5434bb0, bytes(bad))
    if not (changed[0x5434c1f].op_str == "byte ptr [rdi + 2], dl"):
        raise AssertionError()
    if not (not empty_pair(changed)):
        raise AssertionError()
    print("rejected mutated output +2 source SIL -> DL")

with TemporaryDirectory(dir="work") as tmp:
    lib = Path(tmp) / "libprefix.rlib"
    exe = Path(tmp) / "probe"
    rust = ["rustc", "+1.95.0", "--edition=2024", "-O"]
    run(rust + ["--crate-type=rlib", "--crate-name=prefix", source, "-o", lib], check=True)
    run(rust + [packet / "probe.rs", "--extern", f"prefix={lib}", "-o", exe], check=True)
    print("binary-derived selector=store", *cases, flush=True)
    run([exe, *cases], check=True)

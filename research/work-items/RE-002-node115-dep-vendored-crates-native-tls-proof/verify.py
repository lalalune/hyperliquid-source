"""Static node115 native-tls caller and Once callback comparison."""
import hashlib
import struct
import subprocess
import sys
import tarfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

P = Path(__file__).resolve().parent
CACHE = Path("work/tls")
NODE = Path("artifacts/node/115/hl-node")
BUILD = CACHE / "build/target/release/connprobe"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
if not __debug__:
    raise RuntimeError("enable assertions")


def releases():
    for row in (P / "releases.sha256").read_text().splitlines():
        sha, name = row.split()
        v = "0.2." + name.split(".")[0]
        path = CACHE / name
        if not path.exists() and "--fetch" in sys.argv:
            url = f"https://static.crates.io/crates/native-tls/native-tls-{v}.crate"
            subprocess.run(["curl", "-fsSL", url, "-o", path], check=True)
        assert hashlib.sha256(path.read_bytes()).hexdigest() == sha
        with tarfile.open(path) as archive:
            src = archive.extractfile(f"native-tls-{v}/src/imp/openssl.rs").read().decode()
        lines = src.splitlines()
        once = [(i, s.index("call_once") + 1) for i, s in enumerate(lines, 1)
                if "ONCE.call_once(openssl_probe::init_ssl_cert_env_vars)" in s]
        assert once == ([(90, 10)] if v == "0.2.12" else
                        [(93, 10)] if v in ("0.2.10", "0.2.11") else [])
        ctor = src.split("pub fn new(builder: &TlsConnectorBuilder)", 1)[1]
        if once:
            assert ctor.index("init_trust();") < ctor.index("SslConnector::builder")
        print(v, "once", once, "line90", repr(lines[89].strip()))


class Image:
    def __init__(self, path):
        self.file = path.open("rb")
        elf = ELFFile(self.file)
        self.loads = [(s["p_vaddr"], s["p_filesz"], s["p_offset"])
                      for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]
        self.rel = {}
        sym = elf.get_section_by_name(".dynsym")
        data = elf.get_section_by_name(".rela.dyn").data()
        for va, info, add in struct.iter_unpack("<QQq", data):
            if info == 8:
                self.rel[va] = add
            elif info & 0xffffffff == 6:
                self.rel[va] = sym.get_symbol(info >> 32).name

    def read(self, a, n):
        for lo, size, offset in self.loads:
            if lo <= a and a+n <= lo+size:
                self.file.seek(offset+a-lo)
                return self.file.read(n)
        raise ValueError(hex(a))


def rip(i):
    op, = [o for o in i.operands if o.type == cs.CS_OP_MEM]
    assert op.mem.base == cs.x86.X86_REG_RIP and i.disp_size == 4
    return i.address + i.size + i.disp


def body(a, fde, size):
    # Node's .eh_frame uses signed 32-bit PC-relative initial locations.
    length, cie, delta, span = struct.unpack("<IIiI", node.read(fde, 16))
    assert length >= 12 and fde+4-cie in (0xca6ed8, 0x103d604)
    assert fde+8+delta == a and span == size
    ins = list(md.disasm(node.read(a, size), a))
    assert sum(i.size for i in ins) == size
    return {i.address: i for i in ins}


def callback(raw, a, image):
    fields, refs = [], []
    for i in md.disasm(raw, a):
        if "[rip" in i.op_str:
            off = i.address-a+i.disp_offset
            fields.append(off)
            slot = rip(i)
            refs.append(slot if i.mnemonic == "lea" else image.rel[slot])
    assert len(fields) == 3
    fixed = bytes(x for j, x in enumerate(raw)
                  if not any(k <= j < k+4 for k in fields))
    return fields, refs, fixed


def compare(raw, a, candidate):
    offsets, refs, fixed = callback(raw, a, node)
    assert refs == [0x5bae120, 0x64960f8, 0x1680c10]
    assert offsets == candidate[0] and fixed == candidate[2]


def main():
    global node
    with NODE.open("rb") as f:
        assert hashlib.file_digest(f, "sha256").hexdigest() == SHA
    print("RE-002 #3929 node115", SHA)
    print(sys.version.split()[0], cs.__version__, elftools.__version__)
    releases()
    node, build = Image(NODE), Image(BUILD)
    rel = node.rel
    path = b"/home/ubuntu/hl/code_Mainnet/z_vendor/native-tls/src/imp/openssl.rs"
    loc = 0x64960b8
    assert rel[loc] == 0x44057f and node.read(rel[loc], len(path)) == path
    assert struct.unpack("<QII", node.read(loc+8, 16)) == (len(path), 90, 10)
    ctor = 0x475c2e0
    for start, fde, size, site, out, arg in (
        (0x158cdc0, 0x105455c, 9378, 0x158d276, 0x20, 0x710),
        (0x15a02d0, 0x105509c, 774, 0x15a03af, 0x10, 0x58),
        (0x15a6680, 0x10553a4, 8235, 0x15a697f, 0xd0, 0x280),
    ):
        code = list(body(start, fde, size).values())
        k = [i.address for i in code].index(site)
        assert code[k].mnemonic == "call" and code[k].op_str == hex(ctor)
        for i, reg, disp in zip(code[k-2:k], ("rdi", "rsi"), (out, arg)):
            assert i.mnemonic == "lea" and i.op_str == f"{reg}, [rsp + {disp:#x}]"
        assert code[k+1].op_str.endswith(f"qword ptr [rsp + {out:#x}]")
        print(f"{start:#x} call@{site:#x} -> {ctor:#x} rsp+out={out:#x} arg={arg:#x}")
    c = body(ctor, 0x12c60a0, 1297)
    assert rip(c[0x475c2f4]) == rip(c[0x475c757]) == 0x64fdc18
    assert c[0x475c2fa].op_str == "eax, eax"
    assert c[0x475c2fc].mnemonic == "jne" and c[0x475c2fc].op_str == "0x475c749"
    assert rip(c[0x475c765]) == loc and c[0x475c765].op_str.startswith("r8,")
    vt = rip(c[0x475c75e])
    assert vt == 0x64960d0 and [rel[vt+i] for i in (24, 32)] == [0x475c830, 0x475c800]
    assert rel[rip(c[0x475c771])] == 0x5c87d50
    assert c[0x475c777].mnemonic == "jmp" and c[0x475c777].op_str == "0x475c302"
    assert rel[rip(c[0x475c30c])] == "TLS_method" and c[0x475c315].op_str == "rsi, rax"
    assert rel[rip(c[0x475c318])] == 0x5babea0
    print("0x64960b8 openssl.rs:90:10 jne 0x475c749 -> call 0x5c87d50 -> join 0x475c302 -> TLS_method -> 0x5babea0")
    env = body(0x5bae120, 0x13c5c38, 369)
    for lea, call, key in ((0x5bae16a, 0x5bae192, b"SSL_CERT_FILE"),
                           (0x5bae1b0, 0x5bae1da, b"SSL_CERT_DIR")):
        assert node.read(rip(env[lea]), len(key)) == key
        assert rel[rip(env[call])] == 0x5c9faa0
        print(hex(lea), key.decode(), hex(call), "-> 0x5c9faa0")
    symbols = {}
    for line in subprocess.check_output(["nm", "-SC", BUILD], text=True).splitlines():
        cols = line.split(maxsplit=3)
        if len(cols) == 4:
            symbols[int(cols[0], 16)] = (int(cols[1], 16), cols[3])
    base, = [a for a, (_, n) in symbols.items() if n == "native_tls::imp::TlsConnector::new"]
    size = symbols[base][0]
    print("constructor candidate", size, "node", 1297, "delta", size-1297)
    assert size != 1297
    # Recover the candidate dispatch table from its constructor, not symbol order.
    instructions = list(md.disasm(build.read(base, size), base))
    branch = next(i for i in instructions if i.mnemonic == "jne")
    slow = [i for i in instructions if i.address >= branch.operands[0].imm]
    assert symbols[rip(slow[3])][1] == "native_tls::imp::init_trust::ONCE"
    assert slow[4].op_str.startswith("rcx,") and slow[5].op_str.startswith("r8,")
    table, location = rip(slow[4]), rip(slow[5])
    assert struct.unpack("<II", build.read(location+16, 8)) == (90, 10)
    assert slow[9].mnemonic == "jmp" and slow[9].operands[0].imm == branch.address+branch.size
    print("candidate Once location 90:10, vtable slots +32 and +24")
    for a, fde, n, b, label in (
        (0x475c800, 0xefec9c, 34, build.rel[table+32], "Once::call_once"),
        (0x475c830, 0xefecb0, 31, build.rel[table+24], "FnOnce::call_once"),
    ):
        body(a, fde, n)
        assert symbols[b][0] == n and label in symbols[b][1]
        raw, other = node.read(a, n), build.read(b, n)
        candidate = callback(other, b, build)
        assert symbols[candidate[1][0]][1] == "openssl_probe::try_init_openssl_env_vars"
        assert symbols[candidate[1][2]][1] == "core::option::unwrap_failed"
        compare(raw, a, candidate)
        print(hex(a), symbols[b][1], "raw equal", sum(x == y for x, y in zip(raw, other)),
              "/", n, "disp32 offsets", candidate[0], "fixed", candidate[2].hex())
        for pos in (candidate[0][0]-4, candidate[0][0]):
            bad = bytearray(raw)
            bad[pos] ^= 1
            try:
                compare(bytes(bad), a, candidate)
            except (AssertionError, KeyError):
                print("rejected bit flip", hex(a+pos))
            else:
                raise ValueError("corruption accepted")


if __name__ == "__main__":
    main()

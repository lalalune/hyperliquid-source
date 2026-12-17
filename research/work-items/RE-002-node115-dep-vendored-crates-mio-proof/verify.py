"""Static #115 extraction and offline Linux Mio comparison. Run from repo root."""
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import tarfile
import tempfile
import tomllib

import capstone as cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
WORK = Path("work/mio").resolve()
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x5ceed20, 0x5ceeff9
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True
WAVE = "thinlto-wave2-census/"
LOCKS = {
    "1.0.2": WAVE + "w2a",
    "1.0.4": "vendor-census/org-hyper-evm-sync",
    "1.2.0": "vendor-census/reth-workspace-v2.3.0",
    "1.2.4": "rust-vendor-wave7-census/w7_tokio_tower_openssl_net",
    "1.2.5": WAVE + "w2b",
    "1.2.6": "tokio-hyper-stream-error/harness",
}


def digest(b):
    return hashlib.sha256(b).hexdigest()


def packet(name):
    return HERE.parent / ("RE-002-node115-" + name)


def archive(name, version, lock, dest):
    packages = tomllib.loads((packet(lock) / "Cargo.lock").read_text())["package"]
    pin, = [p for p in packages if (p["name"], p["version"]) == (name, version)]
    stem = f"{name}-{version}"
    path = WORK / (stem + ".crate")
    assert digest(path.read_bytes()) == pin["checksum"]
    print(stem, pin["checksum"])
    with tarfile.open(path) as t:
        t.extractall(dest, filter="data")
    return dest / stem / "src"


def builds(dest):
    def rust(*args):
        subprocess.run(["rustc", "+1.95.0", "--edition=2021", "-O",
                        "-C", "overflow-checks=yes", *args], cwd=dest, check=True)

    libc = archive("libc", "0.2.191", LOCKS["1.2.5"], dest)
    rust("--crate-name=libc", "--crate-type=rlib", libc / "lib.rs")
    tokio = archive("tokio", "1.45.1", LOCKS["1.2.5"], dest)
    src = (tokio / "io/ready.rs").read_text()
    constants = re.findall(r"^const (\w+): usize = (0b[01_]+);", src, re.M)
    assert len(constants) == 6
    start = src.index("pub(crate) fn from_mio")
    method = src[start:src.index("\n    }", start) + 6]
    items = "".join(f"const {k}: Self = Self({v});\n" for k, v in constants)
    probe = (HERE / "probe.rs").read_text().replace("// TOKIO", items + method)
    (dest / "main.rs").write_text(probe)
    for version, lock in LOCKS.items():
        root = archive("mio", version, lock, dest)
        event = (root / "event/event.rs").read_text()
        assert "#[repr(transparent)]\npub struct Event {\n    inner: sys::Event," in event
        assert "pub type Event = libc::epoll_event;" in (root / "sys/unix/selector/epoll.rs").read_text()
        assert (root / "event/events.rs").read_text().splitlines()[211] == "        self.pos += 1;"
        dep = ["--extern", "libc=liblibc.rlib"]
        rust("--crate-name=mio", "--crate-type=rlib", '--cfg=feature="os-poll"',
             '--cfg=feature="os-ext"', '--cfg=feature="net"',
             *dep, root / "lib.rs")
        rust(*dep, "-Ldependency=.", "--extern", "mio=libmio.rlib", "main.rs")
        yield subprocess.check_output([dest / "main"])


def rip(i):
    mem = i.operands[-1].mem
    assert mem.base == cs.x86.X86_REG_RIP
    return i.address + i.size + mem.disp


def target():
    inventory = json.loads(packet("vendor-inventory/inventory.json").read_text())
    provenance = json.loads((HERE.parent / "RE-002-build-provenance/provenance-115.json").read_text())
    assert inventory["target"]["sha256"] == provenance["sha256"] == SHA
    item, = [v for v in inventory["vendored"] if v["directory"] == "mio"]
    assert item["source_files"] == ["src/event/events.rs"] and item["version_in_path"] is None
    fact, = [f for f in provenance["facts"] if f["key"] == "crate.z_vendor_dir"
             and f["value"]["dir"] == "mio"]
    assert fact["value"]["version_in_path"] is None
    with open("artifacts/node/115/hl-node", "rb") as f:
        b = f.read()
        assert digest(b) == SHA
        elf = ELFFile(f)

        def read(section, va, n):
            s = elf.get_section_by_name(section)
            off = va - s["sh_addr"]
            assert 0 <= off <= s["sh_size"] - n
            i = s["sh_offset"] + off
            return b[i:i+n]

        # CIE zPLR, FDE pointer encoding 0x1b (pcrel sdata4).
        a = 0x13d3d58
        length, back, delta, size = struct.unpack("<IIiI", read(".eh_frame", a, 16))
        cie = read(".eh_frame", a+4-back, 25)
        assert cie[8:14] == b"\x01zPLR\0" and cie[24] == 0x1b
        assert (length, a+8+delta, size) == (68, START, END-START)
        body = read(".text", START, size)
        assert digest(body) == "db225d79160a4dbfd379cb0f603e5a8c3afe77a41c50f154900c87d39349e240"
        code = {i.address: i for i in MD.disasm(body, START)}
        assert sum(i.size for i in code.values()) == size
        for i in code.values():
            if i.group(cs.CS_GRP_JUMP):
                assert i.operands[0].type == cs.x86.X86_OP_IMM and i.operands[0].imm in code
        loc = rip(code[0x5ceeef6])
        panic = rip(code[0x5ceeefd])
        poll = rip(code[0x5ceedfc])
        assert (loc, panic, poll) == (0x64c64e0, 0x64df520, 0x64eb060)
        rel = elf.get_section_by_name(".rela.dyn")
        slots = {}
        for offset, info, add in struct.iter_unpack("<QQq", rel.data()):
            if offset in (loc, panic, poll):
                slots[offset] = (info & 0xffffffff, info >> 32, add)
        assert slots[loc] == (8, 0, 0x44fb1a) and slots[panic] == (8, 0, 0x1681da0)
        assert slots[poll][0] == 6 and elf.get_section(rel["sh_link"]).get_symbol(slots[poll][1]).name == "epoll_wait"
        path = b"/home/ubuntu/hl/code_Mainnet/z_vendor/mio/src/event/events.rs"
        assert read(".rodata", slots[loc][2], len(path)) == path
        assert b.count(b"z_vendor/mio/") == 1 and b"z_forks/mio/" not in b
        assert b.index(b"z_vendor/mio/") == int(fact["evidence"]["file_offset"], 16)
        assert struct.unpack("<QII", read(".data.rel.ro", loc+8, 16)) == (len(path), 212, 9)
        helper = slots[panic][2]
        lea, = MD.disasm(read(".text", helper+7, 7), helper+7)
        assert read(".rodata", rip(lea), 28) == b"attempt to add with overflow"
        print("node", SHA, "FDE", hex(START), hex(END), digest(body))
        print("epoll_wait", hex(poll), "events.rs:212:9", hex(loc), "add overflow", hex(helper))
        for va in (0x5ceee24, 0x5ceee27, 0x5ceee2a, 0x5ceee34, 0x5ceee38,
                   0x5ceee40, 0x5ceee46, 0x5ceeef0, 0x5ceeef4, 0x5ceeef6, 0x5ceeefd):
            print(hex(va), code[va].bytes.hex(), code[va].mnemonic, code[va].op_str)
        for i in code.values():
            if 0x5ceee4e <= i.address < 0x5ceee9e or 0x5ceeeea <= i.address < 0x5ceeef0:
                print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
        return body


def masks(body):
    # Only the two integer blocks after the event load. No ELF code is run.
    ins = {}
    for lo, hi in [(0x5ceee4e, 0x5ceee9e), (0x5ceeeea, 0x5ceeef0)]:
        for i in MD.disasm(body[lo-START:hi-START], lo):
            ins[i.address] = (i.mnemonic, i.op_str.split(", "), i.address+i.size)
    visited = set()

    def convert(flags):
        regs = {"rax": flags, "rcx": 0}  # xor ecx,ecx kills incoming rcx
        zf = None
        pc = 0x5ceee4e
        while pc != 0x5ceee9e:
            visited.add(pc)
            op, args, pc = ins[pc]
            dst = args[0]
            if op in ("je", "jne", "jmp"):
                if op == "jmp" or zf == (op == "je"):
                    pc = int(dst, 0)
                continue
            if op == "lea":
                # The four LEAs here have no displacement other than +2/+4.
                expr = args[1]
                val = {"[rcx + 2]": lambda: regs["rcx"] + 2,
                       "[rdx + 4]": lambda: regs["rdx"] + 4,
                       "[rax*4]": lambda: regs["rax"] * 4,
                       "[rdx + rax*8]": lambda: regs["rdx"] + regs["rax"] * 8}[expr]()
            elif op == "setne":
                assert dst == "cl" and regs["rcx"] == 0
                val = int(not zf)
            elif op == "not":
                val = ~regs["rsi"]
            else:
                src = args[1]
                right = int(src, 0) if src[0].isdigit() else regs["r"+src[1:]]
                left = regs["rax"] & 255 if dst == "al" else regs.get("r"+dst[1:], 0)
                if op in ("test", "cmp"):
                    zf = (left & right == 0) if op == "test" else (left == right)
                    continue
                if op in ("cmove", "cmovne", "mov"):
                    if op != "mov" and zf != (op == "cmove"):
                        continue
                    val = right
                else:
                    val = {"and": left & right, "or": left | right, "xor": left ^ right}[op]
                    zf = val == 0
            key = "rcx" if dst == "cl" else "r"+dst[1:]
            regs[key] = val & (0xffffffff if dst.startswith("e") else 0xffffffffffffffff)
        return regs["rsi"]

    table = bytes(convert(extra | (i & 31) | ((i & 32) << 8))
                  for extra in (0, 32, 1 << 31, 0xffffdfe0) for i in range(64))
    assert visited == set(ins)
    return table


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip(),
          "capstone", cs.__version__)
    body = target()
    expected = masks(body)
    print("target table", digest(expected), "first 64", expected[:64].hex())
    damaged = bytearray(body)
    # Change CMP EAX,8 to CMP EAX,9 after authentication, before decoding.
    k = 0x5ceee7b - START
    assert damaged[k] == 8
    damaged[k] ^= 1
    bad = masks(damaged)
    rejected = [i for i in range(256) if expected[i] != bad[i]]
    assert rejected == [8, 9]
    print("corrupt cmp rejected at", rejected, "original", expected[8:10].hex(),
          "damaged", bad[8:10].hex())
    with tempfile.TemporaryDirectory(dir=WORK) as tmp:
        for actual in builds(Path(tmp)):
            assert actual == expected and actual != bad
            print("256/256", digest(actual))

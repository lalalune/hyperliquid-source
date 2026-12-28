"""Offline #115 first-poll ABI and locked integration replay. Run at repo root."""
import hashlib
import json
import platform
import struct
import subprocess
import tempfile
import tomllib
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PARENT, CHILD, SELECT = 0x2af0660, 0x2b41b70, 0x595b1a0


def require(ok, message):
    if not ok:
        raise ValueError(message)


def decode():
    print("Python", platform.python_version(), "capstone", cs.__version__, "pyelftools", elftools.__version__)
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    code = {}
    with NODE.open("rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
        require(digest == SHA, "target digest")
        print("node115", digest)
        f.seek(0)
        elf = ELFFile(f)

        def read(va, n):
            f.seek(next(elf.address_offsets(va, n)))
            data = f.read(n)
            require(len(data) == n, "short read")
            return data

        # This CIE uses pcrel sdata4 initial locations and four-byte ranges.
        cie = 0x103d604
        require(read(cie+8, 17) == bytes.fromhex("017a504c5200017810079b11244b051b1b"), "CIE")
        for va, entry, size in [(0x117c600, PARENT, 16257), (0x11834c8, CHILD, 5907),
                                (0x1390cc8, SELECT, 882)]:
            length, back, delta, span = struct.unpack("<IIiI", read(va, 16))
            require(length >= 12 and va+4-back == cie and va+8+delta == entry and span == size, "FDE")
            body = list(md.disasm(read(entry, span), entry))
            require(sum(i.size for i in body) == span, "short decode")
            code.update((i.address, i) for i in body)
            print(f"FDE {va:#x} [{entry:#x},{entry+span:#x}) {span} B {len(body)} instructions")
        for table, first in [(0x6042a8, 0x2af06bb), (0x60499c, 0x2b41baa)]:
            require(table + struct.unpack("<i", read(table, 4))[0] == first, "dispatch[0]")
        rel = elf.get_section_by_name(".rela.dyn").data()
        symbols = elf.get_section_by_name(".dynsym")
        slots = {a: (info & 0xffffffff, info >> 32, add)
                 for a, info, add in struct.iter_unpack("<QQq", rel)
                 if a in (0x64df508, 0x64e7720)}
        kind, sym, add = slots[0x64df508]
        require((kind, symbols.get_symbol(sym).name, add) == (6, "memcpy", 0), "copy import")
        require(slots[0x64e7720] == (8, 0, SELECT), "selector relocation")
        fmt = b"\x18invalid starting height=\xc0\x15 last_applied_height=\xc0\0"
        require(read(0x436a4e, len(fmt)) == fmt, "diagnostic")
    return md, code


def trace(code):
    def seq(pc, recipes):
        for expected in recipes.split("|"):
            i = code[pc]
            actual = (i.mnemonic + " " + i.op_str).strip().replace(" ", "")
            require(actual == expected.replace(" ", ""), f"{pc:#x} {actual} expected {expected}")
            pc += i.size

    def rip(pc, target):
        i = code[pc]
        m = i.operands[-1].mem
        require(m.base == cs.x86.X86_REG_RIP and pc+i.size+m.disp == target, f"RIP {pc:#x}")

    # Follow actual instruction boundaries, taking only the selected branches.
    def walk(pc, stop, taken):
        while pc != stop:
            require(pc < stop, "escaped selected path")
            i = code[pc]
            if pc in taken:
                require(i.group(cs.CS_GRP_JUMP), "missing branch")
                pc = taken.pop(pc)
            else:
                require(i.mnemonic not in ("jmp", "ret", "ud2"), "unexpected terminator")
                pc += i.size
        require(not taken, "missed edge")

    for start, load, table, jump, first in [
        (PARENT, 0x2af06a7, 0x6042a8, 0x2af06b9, 0x2af06bb),
        (CHILD, 0x2b41b96, 0x60499c, 0x2b41ba8, 0x2b41baa)
    ]:
        rip(load+4, table)
        seq(jump-7, "movsxd rax,dword ptr [rcx+rax*4]|add rax,rcx|jmp rax")
        walk(start, first, {jump: first})
    seq(0x2af06a1, "mov rbx,rsi|mov r15,rdi|movzx eax,byte ptr [rsi+0x21]")
    seq(0x2af06c2, "movzx edx,byte ptr [rbx]")
    seq(0x2af06d9, "cmp dl,2|jne 0x2af07eb")
    walk(0x2af06bb, 0x2af0a5f, {0x2af06dc: 0x2af07eb})
    seq(0x2af07ef, "mov rdi,qword ptr [rbx+1]|mov r8,qword ptr [rbx+8]|"
        "mov qword ptr [rsp+0x2d7],r8|mov qword ptr [rsp+0x2d0],rdi")
    seq(0x2af0818, "lea r12,[rbx+0x28]|mov byte ptr [rbx+0x28],dl|"
        "mov rdx,qword ptr [rsp+0x2d0]|mov rdi,qword ptr [rsp+0x2d7]|"
        "mov qword ptr [rbx+0x29],rdx|mov qword ptr [rbx+0x30],rdi")
    seq(0x2af087d, "movups xmm1,xmmword ptr [r12]|movaps xmmword ptr [rsp+0x5a0],xmm1")
    seq(0x2af09e7, "movdqa xmm0,xmmword ptr [rsp+0x5a0]|movdqa xmmword ptr [rsp+0x5f0],xmm0")
    seq(0x2af0a09, "mov byte ptr [rsp+0x611],0|mov edi,0x1158")
    seq(0x2af0a25, "mov r14,rax|lea rsi,[rsp+0x5f0]|mov edx,0x1158|mov rdi,rax")
    rip(0x2af0a38, 0x64df508)
    require(code[0x2af0a38].mnemonic == "call", "memcpy")
    seq(0x2af0a3e, "mov qword ptr [rbx+0x568],r14|mov qword ptr [rsp+0x20],rbp|"
        "lea r14,[rbx+0x568]|lea rdi,[rsp+0x5f0]|mov rsi,r14|mov rdx,r13|call 0x2b41b70")
    seq(0x2b41b93, "mov rbx,qword ptr [rsi]|movzx eax,byte ptr [rbx+0x21]")
    seq(0x2b41bae, "movzx r12d,byte ptr [rbx+1]|mov rsi,qword ptr [rbx+8]")
    seq(0x2b41bcd, "test byte ptr [rbx],1|je 0x2b41d2a")
    seq(0x2b41d2a, "lea r15,[rbx+0x38]|mov qword ptr [rbx+0x38],rsi|cmp r12b,1|jne 0x2b41ecf")
    rip(0x2b41d3c, 0x64e7720)
    require(code[0x2b41d3c].mnemonic == "call", "selector")
    seq(0x595b3d3, "cmp r14,rcx|cmovbe r14,rcx|xor r15d,r15d")
    seq(0x595b353, "mov r15d,1")
    seq(0x595b24c, "mov rax,r15|mov rdx,r14")
    seq(0x2b41d42, "cmp rax,1|jne 0x2b41eb3|mov rax,qword ptr [rdx]|mov rdi,rdx|call qword ptr [rax]|jmp 0x2b41ecf")
    seq(0x2b41eb3, "mov qword ptr [rsp+0x30],rdx|cmp qword ptr [r15],rdx|jb 0x2b42d07")
    seq(0x2b41ecf, "mov r13,qword ptr [r15]")
    seq(0x2b42d07, "mov qword ptr [rsp+0x70],r15")
    seq(0x2b42d18, "lea rcx,[rsp+0x30]|mov qword ptr [rsp+0x80],rcx")
    rip(0x2b42d2d, 0x436a4e)
    seq(0x2b42d46, "ud2")
    walk(0x2b41baa, 0x2b41ecf, {0x2b41bd0: 0x2b41d2a, 0x2b41d46: 0x2b41eb3})
    walk(0x2b41d2a, 0x2b41ecf, {0x2b41d36: 0x2b41ecf})
    walk(0x2b41d42, 0x2b41ecf, {0x2b41d54: 0x2b41ecf})
    walk(0x2b41eb3, 0x2b42d46, {0x2b41ebb: 0x2b42d07})


def static_check():
    md, code = decode()
    trace(code)
    for pc in (0x2af07ef, 0x2af07f3, 0x2af082f, 0x2af0833, 0x2af0a38, 0x2af0a5f,
               0x2b41bae, 0x2b41bb3, 0x2b41d2e, 0x2b41d3c, 0x595b24c, 0x595b24f, 0x2b41ebb):
        ins = code[pc]
        print(hex(pc), ins.bytes.hex(), ins.mnemonic, ins.op_str)
    for pc, value in [(0x2af07f3, 9), (0x2b41ebb, 0x8c)]:
        bad = bytearray(code[pc].bytes)
        bad[-1 if pc == 0x2af07f3 else 1] = value
        try:
            trace({**code, pc: next(md.disasm(bytes(bad), pc))})
        except ValueError as error:
            require(str(error).startswith(hex(pc)), "unrelated rejection")
            print("rejected", bad.hex(), error)
        else:
            raise ValueError("accepted corrupt operand")



def build(out):
    lock = Path("src/hl-node/Cargo.lock")
    packages = tomllib.loads(lock.read_text(encoding="utf-8"))["package"]
    print("hl-node lock", hashlib.sha256(lock.read_bytes()).hexdigest(), len(packages), "packages")
    require(all("source" not in pkg for pkg in packages), "external lock source")
    graph = {pkg["name"]: pkg.get("dependencies", []) for pkg in packages}
    for caller, callee in [("hl-node", "node115-db"), ("node115-db", "node115-replica-end-height"),
                           ("node115-replica-end-height", "node115-startup-admission"),
                           ("node115-replica-end-height", "node115-reverse-path-components")]:
        require(callee in graph[caller], f"missing {caller} -> {callee}")
    cmd = ["cargo", "+1.95.0", "build", "-j2", "--offline", "--locked", "--manifest-path",
           "src/hl-node/Cargo.toml", "--bin", "hl-node", "--target-dir", "work/jib-target",
           "--message-format=json"]
    print(*cmd)
    result = subprocess.run(cmd, capture_output=True, text=True)
    artifacts = {}
    for line in result.stdout.splitlines():
        row = json.loads(line)
        if row["reason"] == "compiler-artifact":
            artifacts[row["target"]["name"]] = Path(row["filenames"][0])
        elif row["reason"] == "compiler-message" and row["message"]["level"] == "error":
            print(row["message"]["rendered"])
    if "patch `zerocopy" in result.stderr:
        print("Cargo warning: unused zerocopy patch")
    if result.returncode:
        print(result.stderr)
        result.check_returncode()
    for name in ("hl-node", "node115_db", "node115_replica_end_height", "node115_startup_admission",
                 "node115_reverse_path_components"):
        require(artifacts[name].is_file(), name)
        print("built", artifacts[name].name)
    db = artifacts["node115_db"]
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    subprocess.run(["rustc", "+1.95.0", "--edition=2024", str(PACKET/"startup.rs"),
                    "-L", f"dependency={db.parent}", "--extern", f"node115_db={db}",
                    "-o", out], check=True)

    symbol = "node115_replica_end_height::latest_end_height"
    for binary in (artifacts["hl-node"], out):
        names = subprocess.check_output(["nm", "-C", "--defined-only", binary], text=True)
        found = any(line.endswith(" " + symbol) for line in names.splitlines())
        print(binary.name, symbol, "defined", found)
        if binary == out:
            require(found, "adapter missing selector")


def fixtures(tmp):
    driver = tmp/"startup"
    build(driver)
    root = tmp/"data/replica_cmds"
    date = root/"0001/20261217"
    date.mkdir(parents=True)
    # The uncompressed filename plus two LF bytes crosses the signed boundary.
    file = date/"9223372036854775806"
    file.write_bytes(b"one\n\ntail")
    (date/"9999999999999999999.lz4").write_bytes(b"ignored")
    end = 1 << 63

    def frame(route, mode, height, state=0):
        data = bytearray([0xa5]*34)
        data[0], data[1], data[33] = route, mode, state
        struct.pack_into("<Q", data, 8, height)
        return data.hex()

    def run(rows):
        actual = subprocess.check_output([driver, root], input="".join(k+"\n" for k in rows),
                                         text=True).splitlines()
        require(actual == list(rows.values()), f"{actual} != {rows}")
        for key, result in zip(rows, actual):
            print(key[:4], key[16:32], "state", key[66:], "=>", result)

    run({
        frame(0, 1, end-1): "invalid starting height=9223372036854775807 last_applied_height=9223372036854775808",
        frame(0, 1, end): "Proceed(9223372036854775808)",
        frame(0, 1, 2**64-1): "Proceed(18446744073709551615)",
        frame(0, 0, 7): "Disabled(7)",
        frame(0, 2, 8): "Disabled(8)",
        frame(1, 1, 9): "AlternateChild",
        frame(2, 1, 10): "OtherPoll",
        frame(0, 1, 11, 3): "outside initial poll",
        frame(0, 1, 12)[:-2]: "short parent",
    })
    file.rename(date/"malformed")
    run({frame(0, 1, 13): "Unavailable(13)"})


if __name__ == "__main__":
    static_check()
    with tempfile.TemporaryDirectory(dir="work") as directory:
        fixtures(Path(directory))

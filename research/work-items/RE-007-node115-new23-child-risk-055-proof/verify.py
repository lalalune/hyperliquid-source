"""Offline RE-007 #3916. Run from the repository root with Python 3."""
import hashlib
import json
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

P = Path(__file__).resolve().parent
IMAGE = Path("artifacts/node/115/hl-node")
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SELECT, ROWS, SET, VEC, NEXT = 0x4479a20, 0x3c6df60, 0x451e9b0, 0x3dad900, 0x3d66a60
TREE, SORT, BULK = 0x3904b80, 0x4363500, 0x38ffff0
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def require(ok, message):
    if not ok:
        raise ValueError(message)


def decode(start, data):
    ins = {i.address: i for i in md.disasm(data, start)}
    require(sum(i.size for i in ins.values()) == len(data), "decode")
    return ins


def load():
    with IMAGE.open("rb") as f:
        require(hashlib.file_digest(f, "sha256").hexdigest() == DIGEST, "image")
        elf = ELFFile(f)
        text = elf.get_section_by_name(".text")
        base, code = text["sh_addr"], text.data()
        eh = elf.get_section_by_name(".eh_frame")
        frame = eh.data()
        dyn = elf.get_section_by_name(".rela.dyn")
        symbols = elf.get_section(dyn["sh_link"])
        memcpy = [r for r in dyn.iter_relocations() if r["r_offset"] == 0x64df508]
        require(len(memcpy) == 1 and memcpy[0]["r_info_type"] == 6 and
                symbols.get_symbol(memcpy[0]["r_info_sym"]).name == "memcpy", "GLOB_DAT")
    print("node115", DIGEST, "capstone", cs.__version__, "pyelftools", elftools.__version__)
    sizes = {SELECT:617, ROWS:383, SET:300, VEC:858, NEXT:886, TREE:938, SORT:377, BULK:277}
    bodies = {}
    with open("work/index/node-115-fde.tsv") as index:
        next(index)
        for line in index:
            va, end, _, section, fde, cie, *_ = line.split("\t")
            a = int(va, 16)
            if a not in sizes:
                continue
            # Both CIEs specify DW_EH_PE_pcrel | DW_EH_PE_sdata4 for R.
            va, cv = int(fde, 16), int(cie, 16)
            offset = cv - eh["sh_addr"]
            header = frame[offset+8:offset+17]
            require(header.startswith(b"\x01zR\0\x01\x78\x10\x01\x1b") or
                    (header == b"\x01zPLR\0\x01\x78\x10" and frame[offset+24] == 27), "CIE")
            _, back, rel, size = struct.unpack_from("<IIii", frame, va-eh["sh_addr"])
            require(va+4-back == cv and va+8+rel == a and size == sizes[a]
                    and a+size == int(end, 16) and section == ".text", "FDE")
            bodies[a] = code[a-base:a-base+size]
            print(f"FDE {va:#x} {a:#x}..{a+size:#x} {size}")
    require(bodies.keys() == sizes.keys(), "missing FDE")
    # Scan E8 candidates only. Check boundaries below in their caller FDEs.
    refs = {a: [] for a in (ROWS, SET, VEC, NEXT)}
    pos = code.find(b"\xe8")
    while 0 <= pos <= len(code)-5:
        dst = base+pos+5+struct.unpack_from("<i", code, pos+1)[0]
        if dst in refs:
            refs[dst].append(base+pos)
        pos = code.find(b"\xe8", pos+1)
    for a, sites in refs.items():
        print(f"E8 -> {a:#x}", *map(hex, sites))
    require(refs == {ROWS:[0x4479be8], SET:[0x4479c70], VEC:[0x451e9de],
                     NEXT:[0x3dad91c, 0x3dadad0]}, "E8 inventory")
    return bodies


def registered(bodies):
    prior = P.parent / "RE-004-account-selector-115"
    rec = json.loads((prior / "records.json").read_text())["records"][0]
    raw = (prior / "bodies.bin").read_bytes()[rec["source_offset"]:][:617]
    require(hashlib.sha256(raw).hexdigest() == rec["source_body_sha256"], "selector source")
    diffs = {j for j, (x,y) in enumerate(zip(raw, bodies[SELECT])) if x != y}
    mask = set()
    for r in rec["relocations"]:
        j = r["offset"]
        mask.update(range(j, j+r["width"]))
        if j in (457, 593):
            print(f"selector +{j} {r['symbol']} raw={raw[j:j+4].hex()} "
                  f"target={bodies[SELECT][j:j+4].hex()} changed={len(diffs & set(range(j,j+4)))}")
    require(len(diffs) == 21 and len(mask) == 24 and not diffs-mask, "selector differences")
    print("selector 596/617 raw, 593/593 outside 6 ELF fields")


def reachable(ins, start):
    pending, live = [start], set()
    while pending:
        a = pending.pop()
        if a in live:
            continue
        live.add(a)
        i = ins[a]
        if i.group(cs.CS_GRP_JUMP):
            pending.append(i.operands[0].imm)
        if i.mnemonic not in ("ret", "jmp", "ud2"):
            pending.append(a+i.size)
    return live


def binding(bodies):
    ops, live = {}, set()
    for a in (SELECT, SET, VEC, NEXT):
        ins = decode(a, bodies[a])
        live.update(reachable(ins, a))
        ops.update(ins)

    def seq(a, pattern):
        for want in pattern.split("; "):
            i = ops[a]
            got = i.mnemonic + " " + i.op_str.replace("qword ptr ", "").replace("xmmword ptr ", "")
            require(a in live and got == want, f"{a:#x}: {got} expected {want}")
            a += i.size

    for a, target in [(0x4479be8, ROWS), (0x4479c70, SET), (0x451e9de, VEC),
                      (0x3dad91c, NEXT), (0x3dadad0, NEXT), (0x3d66b3c, TREE),
                      (0x3d66d26, TREE), (0x451ea8b, SORT), (0x451ea24, BULK)]:
        seq(a, f"call {target:#x}")
    seq(0x4479bdb, "lea rdi, [rsp + 8]; lea rsi, [rsp + 0x90]; call 0x3c6df60; "
        "mov rsi, [rsp + 8]; mov rax, [rsp + 0x10]; mov rcx, [rsp + 0x18]; "
        "mov rdx, [rsp + 0x20]; mov rdi, rsi; neg rdi; jno 0x4479c20")
    seq(0x4479c20, "mov edi, 2; mov [rsp + 8], rdi; mov [rsp + 0x10], rsi; "
        "mov [rsp + 0x18], rax; mov [rsp + 0x20], rcx; mov [rsp + 0x28], rdx")
    seq(0x4479c56, "mov [rsp + 0x50], 0; mov [rsp + 0x70], 0; lea rsi, [rsp + 8]; "
        "mov rdi, rbx; call 0x451e9b0")
    seq(0x451e9c3, "lea r14, [rsp + 0x28]; mov edx, 0x88; mov rdi, r14")
    for site in [0x451e9d0, 0x3dada7e]:
        i = ops[site]
        require(i.mnemonic == "call" and i.address+i.size+i.disp == 0x64df508, "memcpy")
    seq(0x451e9d6, "lea rdi, [rsp + 0x10]; mov rsi, r14; call 0x3dad900; "
        "mov r15, [rsp + 0x20]; test r15, r15; je 0x451ea2b; "
        "mov r14, [rsp + 0x18]; cmp r15, 1; jne 0x451ea6d")
    seq(0x451ea6d, "cmp r15, 0x15; jae 0x451ea9e; mov rax, r15; shl rax, 4; "
        "lea r12, [rax + rax*2]; mov r13d, 0x30; lea rsi, [r14 + r13]; "
        "mov rdi, r14; call 0x4363500; add r13, 0x30; cmp r12, r13; jne 0x451ea84")
    seq(0x3dad917, "lea rdi, [rsp + 0x60]; call 0x3d66a60; cmp dword ptr [rsp + 0x60], 2; jne 0x3dad952")
    seq(0x3dada3b, "movups xmm0, [rsp + 0x60]; movups xmm1, [rsp + 0x70]; "
        "movups xmm2, [rsp + 0x80]; movups [rbp + 0x20], xmm2; "
        "movups [rbp + 0x10], xmm1; movups [rbp], xmm0")
    seq(0x3dadaa0, "movups xmm0, [rsp + 0x20]; movups xmm1, [rsp + 0x30]; "
        "movups xmm2, [rsp + 0x40]; movups [rbp + rbx + 0x20], xmm2; "
        "movups [rbp + rbx + 0x10], xmm1; movups [rbp + rbx], xmm0; "
        "inc r14; mov [rsp + 0x10], r14; add rbx, 0x30; mov rdi, r12; mov rsi, r15; "
        "call 0x3d66a60; cmp dword ptr [rsp + 0x20], 2; je 0x3dadbbe")

    seq(0x3d66a6e, "mov r14, rsi; mov rbx, rdi; mov rdi, [rsi + 0x48]; "
        "test rdi, rdi; je 0x3d66abd; mov r15, [r14 + 0x50]; "
        "cmp r15, [r14 + 0x60]; je 0x3d66a9c; lea rax, [r15 + 0x30]; "
        "mov [r14 + 0x50], rax; mov rax, [r15]; cmp rax, 2; jne 0x3d66daa")
    for a, tree in [(0x3d66abd, 0x3d66b36), (0x3d66cb1, 0x3d66d20)]:
        seq(a, f"mov rax, [r14]; cmp rax, 3; je 0x3d66b93; cmp eax, 2; jne {tree:#x}; "
            "mov rax, [r14 + 0x20]; test rax, rax; je 0x3d66b93; "
            "mov rcx, [r14 + 0x18]; lea rdx, [rcx + 1]; mov rsi, [r14 + 8]; mov rdi, [r14 + 0x10]")
    for a in [0x3d66b0b, 0x3d66d01]:
        seq(a, "lea rax, [rcx + rcx*2]; shl rax, 4; mov r13, [rdi + rax + 0x18]; "
            "mov r15, [rdi + rax + 0x20]; mov rbp, [rdi + rax + 0x28]")
    for a in [0x3d66b4a, 0x3d66d3e]:
        seq(a, "mov rcx, [rsp + 0x10]; lea rcx, [rcx + rcx*2]; mov r13, [rax + rcx*8 + 8]; "
            "mov r15, [rax + rcx*8 + 0x10]; mov rbp, [rax + rcx*8 + 0x18]")
    for a in [0x3d66c24, 0x3d66d69]:
        seq(a, "lea r12, [rbp*2]; add r12, rbp; shl r12, 4")
    seq(0x3d66c55, "add r12, r15")
    seq(0x3d66d78, "add r12, r15; mov rdi, [r14 + 0x48]; test rdi, rdi; je 0x3d66c60")
    seq(0x3d66c60, "mov [r14 + 0x48], r15; mov [r14 + 0x50], r15; "
        "mov [r14 + 0x58], r13; mov [r14 + 0x60], r12; cmp r15, r12; je 0x3d66c8a; "
        "lea rax, [r15 + 0x30]; mov [r14 + 0x50], rax; mov rax, [r15]; cmp rax, 2; jne 0x3d66daa")
    seq(0x3d66daa, "mov [rbx], rax; movups xmm0, [r15 + 8]; movups xmm1, [r15 + 0x18]; "
        "movups [rbx + 8], xmm0; movups [rbx + 0x18], xmm1; "
        "mov rax, [r15 + 0x28]; mov [rbx + 0x28], rax")
    seq(0x3d66b36, "mov rdi, rsp; mov rsi, r14; call 0x3904b80; mov rax, [rsp]; "
        "test rax, rax; je 0x3d66b76")
    seq(0x3d66d20, "mov rdi, rsp; mov rsi, r14; call 0x3904b80; mov rax, [rsp]; "
        "movabs r13, 0x8000000000000000; test rax, rax; je 0x3d66d56")
    seq(0x3d66b22, "movabs rax, 0x8000000000000000; cmp r13, rax; je 0x3d66b93; jmp 0x3d66c24")
    seq(0x3d66b62, "movabs rax, 0x8000000000000000; cmp r13, rax; je 0x3d66b93; jmp 0x3d66c24")
    seq(0x3d66d18, "jmp 0x3d66d56")
    seq(0x3d66d56, "movabs rax, 0x8000000000000000; cmp r13, rax; je 0x3d66b93")
    seq(0x3d66c33, "mov rdi, [r14 + 0x48]; test rdi, rdi; je 0x3d66c55")
    seq(0x3d66ca9, "mov [r14 + 0x48], 0")
    seq(0x3dada6b, "lea r15, [rsp + 0x90]; mov edx, 0x88; mov rdi, r15; mov rsi, r14")
    seq(0x3dada84, "mov r14d, 1; mov ebx, 0x30; lea r12, [rsp + 0x20]; mov r13, rsp; jmp 0x3dadaca")
    seq(0x3dadbcb, "mov rcx, [rsp + 0x10]; mov rax, [rsp + 0x18]; "
        "mov [rax + 0x10], rcx; movups xmm0, [rsp]; movups [rax], xmm0")
    return ops


def rust():
    def run(*args):
        return subprocess.check_output(args, text=True).strip()

    compiler = ["rustc", "+1.95.0"]
    print(run(*compiler, "-V"))
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        out = Path(tmp)
        messages = run("cargo", "+1.95.0", "build", "--offline", "--locked", "-j2",
                       "--manifest-path", "src/node115-risk-deficit-rows/rows/Cargo.toml",
                       "--target-dir", tmp, "--message-format=json", "-q")
        libs = {}
        for line in messages.splitlines():
            msg = json.loads(line)
            if msg["reason"] == "compiler-artifact":
                libs[msg["target"]["name"]] = msg["filenames"][0]
        args = compiler + ["--edition=2021", str(P/"binding.rs"), "-L", f"dependency={out}/debug/deps"]
        for name in ["rows", "state", "rayon"]:
            args.extend(["--extern", name+"="+libs[name]])
        obj = out/"binding.o"
        run(*args, "--crate-type=lib", "-O", "--emit=obj", "-o", obj)
        with obj.open("rb") as f:
            elf = ELFFile(f)
            s = elf.get_section_by_name(".text.into_deficits")
            require(s and not elf.get_section_by_name(".rela.text.into_deficits"), "projection ELF")
            print("Rust into_deficits", s.data().hex(), "ELF relocations=0 helpers=0")
        test = out/"binding-test"
        run(*args, "--test", "-o", test)
        result = run(test, "--test-threads=1")
        require("1 passed" in result, "Rust tests")
        print("PASS rows::L1Map forward projection 0/64/65, empty refill, distinct inner user, None/Some")


if __name__ == "__main__":
    bodies = load()
    registered(bodies)
    ops = binding(bodies)
    print("PASS selector -> 136-byte iterator -> first/refill -> 48-byte copy -> short sort")
    for site in (0x3d66b18, 0x3d66b58, 0x3d66d0e, 0x3d66d4c, 0x3d66db2, 0x3d66dbb):
        print(f"{site:#x}", ops[site].bytes.hex(), ops[site].mnemonic, ops[site].op_str)
    for name, a, wrong in [("missing final return", NEXT, bodies[NEXT][:-1]),
                           ("misbound vector helper", VEC, bodies[NEXT])]:
        try:
            binding({**bodies, a: wrong})
        except (KeyError, ValueError) as err:
            print("REJECT", name, hex(err.args[0]) if isinstance(err, KeyError) else str(err))
        else:
            raise ValueError("accepted " + name)
    rust()

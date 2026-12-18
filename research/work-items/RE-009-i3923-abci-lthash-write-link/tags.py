"""Bind the rmp-serde 1.3.0 result layout to the three store consumers."""
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, "research/work-items/RE-009-i3923-abci-lthash-arc-link")
from revm import SHA, h, require, sha, u

HERE = Path(__file__).resolve().parent
HIGH = 1 << 63


def build(base, t):
    libs = base/"db-target/release/deps"
    cmd = "rustc +1.95.0 --crate-type=lib --edition=2021 -O -Coverflow-checks=yes --emit=obj".split()
    cmd += ["-L", "dependency="+str(libs)]
    for dep in ("rmp_serde", "rmp"):
        lib, = libs.glob("lib"+dep+"-*.rlib")
        cmd += ["--extern", dep+"="+str(lib)]
    with TemporaryDirectory(dir="work") as path:
        obj = Path(path)/"model.o"
        subprocess.run(cmd+["-o", str(obj), str(HERE/"model.rs")], check=True)
        raw = obj.read_bytes()
        funcs = h.functions([obj], "")
    print(" ".join(cmd).replace(str(base), "$build"), "-o $out/model.o $p/model.rs")
    print("ET_REL", sha(raw))
    bodies = {}
    for f in funcs:
        name = "release" if "45drop_in_place" in f.name else f.name
        bodies[name] = {i.address: i for i in t.disassemble(0, f.body)}
        print(name, f.body.hex(), f.relocations)
    for name, low in [("done", 4), ("invalid_value", 0), ("invalid_marker", 0),
                      ("unknown", 1), ("invalid_model", 2), ("limit", 3)]:
        d = bodies[name]
        require(d[3].mnemonic == "movabs" and d[3].op_str == f"rcx, {HIGH+low:#x}" and
                d[13].op_str == "qword ptr [rdi], rcx", name)
        if low == 0:
            require(d[16].op_str == "qword ptr [rdi + 8], "+str(int(name == "invalid_value")) and
                    d[24].op_str == "qword ptr [rdi + 0x10], rsi", "nested error")
    d = bodies["syntax"]
    require([d[x].op_str for x in (3, 7, 11, 14)] == ["rcx, qword ptr [rsi + 0x10]",
            "qword ptr [rdi + 0x10], rcx", "xmm0, xmmword ptr [rsi]", "xmmword ptr [rdi], xmm0"], "String")
    d = bodies["finish"]
    require(d[7].op_str == f"rax, {HIGH+4:#x}" and d[17].op_str == "qword ptr [rsi], rax"
            and d[20].mnemonic == "jne" and d[20].operands[0].imm == 38 and
            [d[i].op_str for i in (78, 85, 93)] ==
            ["qword ptr [rbx], 0", "qword ptr [rbx + 8], 1", "qword ptr [rbx + 0x10], 0"], "finish")
    d = bodies["release"]
    require([d[i].mnemonic+" "+d[i].op_str for i in (8,11,21,24,27,32,36,40,44,58,61,63,150)] ==
            ["mov rsi, qword ptr [rdi]", "movabs rcx, 0x8000000000000000", "xor rcx, rsi",
             "test rsi, rsi", "mov eax, 4", "cmovs rax, rcx", "lea rcx, [rax - 1]", "cmp rcx, 3",
             "jae 0x3a", "test rax, rax", "jne 0x96", "mov rax, qword ptr [rdi + 0x10]",
             "test rsi, rsi"], "error release")
    fn, = [f for f in funcs if f.name == "finish"]
    require([(f["offset"], f["kind"]) for f in fn.fields] == [(63, 9), (74, 4)] and
            "rust_dealloc" in fn.fields[0]["symbol"] and
            "45drop_in_place$LT$rmp_serde..encode..Error" in fn.obj.secs[fn.fields[1]["section"]]["name"],
            "finish cleanup")
    return raw


def check(t, va, const, plain, named, io_call, empty, put, status, buf, serializer, code):
    ins = t.disassemble(va, code)
    index = {i.address: n for n,i in enumerate(ins)}

    def at(pc, offset=0):
        return ins[index[pc]+offset]

    def exact(pc, offset, mnemonic, op):
        i = at(pc, offset)
        require((i.mnemonic, i.op_str) == (mnemonic, op), (hex(pc), offset, i.mnemonic, i.op_str))

    def slot(pc, addr):
        i = at(pc)
        require(i.mnemonic == "call" and i.op_str.startswith("qword ptr [rip + ") and
                i.address+i.size+i.operands[0].mem.disp == addr, "slot")

    def stack(n):
        return f"[rsp + {n:#x}]"

    word, tag, cap, ptr = ("r15", "r12", "r15", "r13") if buf == 32 else ("r13", "r15", "rbx", "rbx")
    exact(const, 0, "movabs", f"{tag}, {HIGH+4:#x}")
    for pc in (plain, named):
        exact(pc, -3, "lea", "rdi, "+stack(status))
        exact(pc, 0, "call", hex(serializer))
    exact(named, 1, "jmp", hex(plain+5))
    exact(plain, 1, "mov", word+", qword ptr "+stack(status))
    exact(plain, 2, "cmp", word+", "+tag)
    error = at(plain, 3).operands[0].imm
    exact(plain, 3, "jne", hex(at(plain, 8 if buf==32 else 9).address))
    for i, reg in enumerate((cap, tag, "r8")):
        exact(plain, 4+i, "mov", reg+", qword ptr "+stack(buf+i*8))
    exact(error, -1, "jmp", hex(at(empty, 3).address))
    first = 0 if buf == 32 else 1
    exact(error, first, "mov", ptr+", qword ptr "+stack(status+8))
    exact(error, first+1, "mov", "r14, qword ptr "+stack(status+16))
    exact(error, first+2, "mov", "rsi, qword ptr "+stack(buf))
    exact(error, first+3, "test", "rsi, rsi")
    exact(error, first+4, "je", hex(at(error, first+8).address))
    exact(error, first+5, "mov", "rdi, qword ptr "+stack(buf+8))
    slot(at(error, first+7).address, 0x64df4a0)
    for i,reg in enumerate((word, ptr, "r14")):
        exact(error, first+8+i, "mov", "qword ptr "+stack(status+i*8)+", "+reg)
    add = at(error, first+11).address
    for i,(op,args) in enumerate([("add",tag+", -4"), ("xor",tag+", "+word), ("test",word+", "+word),
                                  ("mov","eax, 4"), ("cmovs","rax, "+tag), ("lea","rcx, [rax - 1]"),
                                  ("cmp","rcx, 3")]):
        exact(add, i, op, args)
    restore = [i for i in ins[index[add]+7:index[io_call]-4]]
    require(len(restore) == (1 if buf == 32 else 2) and all(i.mnemonic == "mov" for i in restore),
            "preserve arithmetic flags")
    exact(io_call, -4, "jb", hex(empty))
    exact(io_call, -3, "test", "rax, rax")
    exact(io_call, -2, "jne", hex(at(empty, -6).address))
    exact(io_call, -1, "lea", "rdi, "+stack(status+16))
    exact(io_call, 0, "call", "0x3d57fc0")
    exact(io_call, 1, "jmp", hex(empty))
    exact(empty, -6, "test", word+", "+word)
    exact(empty, -5, "je", hex(empty))
    exact(empty, -4, "mov", "rdi, "+ptr)
    exact(empty, -3, "mov", "rsi, "+word)
    slot(at(empty,-1).address, 0x64df4a0)
    exact(empty, 0, "mov", tag+"d, 1")
    exact(empty, 1, "xor", "r15d, r15d" if buf==32 else "ebx, ebx")
    exact(empty, 2, "xor", "r8d, r8d")
    require(index[put] == index[empty]+8, "join")
    exact(put, -1, "mov", "rcx, "+tag)
    slot(put, 0x64e7398)
    return [const+2, at(plain,3).address, at(add,6).address+3, io_call+1, at(empty,2).address+2]


def main():
    t = u.Target()
    print("RE-009 #3923", SHA)
    require(t.relative[0x64df4a0] == 0x635de30 and t.relative[0x64e7398] == 0x5d34a50, "target slots")
    require(Path(sys.argv[1]).resolve() != Path(sys.argv[2]).resolve(), "two builds")
    require(build(Path(sys.argv[1]), t) == build(Path(sys.argv[2]), t), "object drift")
    for item in [
        (0x3d49a60,0x3d49dc5,0x3d49e4c,0x3d49f71,0x3d49ee1,0x3d49f8e,0x3d49faa,32,112,0x38c3e70),
        (0x3d48af0,0x3d48e4a,0x3d48ece,0x3d48fed,0x3d48f60,0x3d4900a,0x3d49026,96,48,0x3916360),
        (0x3d49270,0x3d49665,0x3d496e9,0x3d49809,0x3d49773,0x3d49826,0x3d49843,96,32,0x43c43a0),
    ]:
        start = item[0]
        code = t.body(start)
        mutations = check(t, *item, code)
        print(hex(start), sha(code), "rejected", *map(hex, mutations))
        for a in mutations:
            bad = bytearray(code)
            bad[a-start] ^= 1
            try:
                check(t, *item, bytes(bad))
            except ValueError:
                continue
            raise ValueError("missed mutation "+hex(a))


if __name__ == "__main__":
    main()

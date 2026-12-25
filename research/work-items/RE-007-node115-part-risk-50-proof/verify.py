"""Offline ELF and connected Rust check. Run from the checkout root."""
import contextlib
import io
import csv
import hashlib
import re
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

assert __debug__, "run without -O"
P = Path(__file__).resolve().parent.relative_to(Path.cwd())
SRC = Path("src/node115-risk-position-readers/connected")
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SIZE, TWIN, WORD = 0x44895f0, 0x446bcd0, 0x448a370
GET, HASH, FIND, WRITE = 0x4716be0, 0x4717440, 0x3ee6740, 0x45927a0
TREE, RING = 0x35be560, 0x455cb20
names = {SIZE:"8user_szi", WORD:"17user_position_f30", GET:"3get17h",
         HASH:"4hash17h", FIND:"4find17h", WRITE:"Hasher5write",
         TREE:"11search_tree", RING:"16binary_search_by"}
edges = {SIZE:[GET,TREE,RING], WORD:[GET,TREE,RING], TWIN:[GET,TREE,RING],
         GET:[HASH,FIND], HASH:[WRITE]}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def target():
    with NODE.open("rb") as stream, open("work/index/node-115-fde.tsv") as index:
        assert hashlib.file_digest(stream, "sha256").hexdigest() == SHA
        print("Linux x86_64 #115", SHA)
        elf = ELFFile(stream)

        def read(section, va, n):
            s = elf.get_section_by_name(section)
            off = va - s["sh_addr"]
            assert 0 <= off <= s["sh_size"] - n
            stream.seek(s["sh_offset"] + off)
            return stream.read(n)

        out = {}
        for row in csv.DictReader(index, delimiter="\t"):
            a = int(row["start_va"], 16)
            if a not in names and a != TWIN:
                continue
            f = int(row["fde_va"], 16)
            length, back, delta, n = struct.unpack("<IIiI", read(".eh_frame", f, 16))
            # zR CIE, signed four-byte PC-relative FDE initial location
            assert read(".eh_frame", f + 4 - back, 17).hex() == "1400000000000000017a5200017810011b"
            assert length >= 12 and f + 8 + delta == a and a+n == int(row["end_va"],16)
            out[a] = read(".text", a, n)
            print(f"FDE {f:x} [{a:x},{a+n:x}) {n}")
        assert out.keys() == names.keys() | {TWIN}
        return out


def build(tmp):
    version = subprocess.check_output(["rustc","+1.95.0","-V"], text=True).strip()
    assert version.startswith("rustc 1.95.0 ")
    print(version)
    cargo = ["cargo","+1.95.0","test","--locked","--offline","-j2","--release",
             "--manifest-path", SRC/"Cargo.toml","--target-dir",tmp]
    run = subprocess.check_output(cargo, text=True)
    assert "test tests::lookup_boundaries ... ok" in run
    print("lookup_boundaries ok")
    deps = tmp/"release/deps"
    lib, = deps.glob("libindexmap-*.rlib")
    subprocess.run(["rustc","+1.95.0","--edition=2021","--target=x86_64-unknown-linux-gnu",
                    "-Copt-level=3","-Coverflow-checks=yes","-Ccodegen-units=16",
                    "-Cllvm-args=-import-instr-limit=40","-Csave-temps","-Crelocation-model=pie",
                    "--extern",f"indexmap={lib}","-L",f"dependency={deps}",
                    "--out-dir",tmp,P/"probe.rs"], check=True)
    bodies = {}
    for path in tmp.glob("probe.probe.*rcgu.o"):
        with path.open("rb") as stream:
            elf = ELFFile(stream)
            for section in elf.iter_sections():
                if not section.name.startswith(".text.") or not any(
                        name in section.name for name in names.values()):
                    continue
                fields = []
                rela = elf.get_section_by_name(".rela"+section.name)
                if rela:
                    table = elf.get_section(rela["sh_link"])
                    for r in rela.iter_relocations():
                        sym = table.get_symbol(r["r_info_sym"])
                        name = sym.name or elf.get_section(sym["st_shndx"]).name
                        fields.append((r["r_offset"],r["r_info_type"],r["r_addend"],name))
                bodies[section.name] = section.data(), sorted(fields)
    return bodies


def decode(a, data):
    ins = list(md.disasm(data,a))
    assert sum(i.size for i in ins) == len(data)
    starts = {i.address for i in ins}
    for i in ins:
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].imm in starts
    return ins


def calls(ins):
    return [i for i in ins if i.mnemonic == "call" and i.operands[0].type == cs.CS_OP_IMM]


def reader(ins):
    # Preserve every branch destination by instruction index after folding
    # only the two capacity sequences. Neither has an interior branch target.
    addresses = []
    lines = []
    for i in ins:
        addresses.append(i.address)
        if i.group(cs.CS_GRP_JUMP):
            lines.append((i.mnemonic,i.operands[0].imm))
        elif i.mnemonic == "call" and i.operands[0].type == cs.CS_OP_IMM:
            lines.append("direct call")
        else:
            lines.append(i.mnemonic+" "+re.sub(r"\[rip[^]]*\]", "[rip]", i.op_str))
    for label, alternatives in [
        ("capacity overflow test", [
            ["xor eax, eax","cmp rax, qword ptr [rbx]"],
            ["mov r14, qword ptr [rbx]","mov rax, r14","neg rax"]]),
        ("wrap and load base", [
            ["mov rax, qword ptr [rbx]","xor ecx, ecx","cmp rdx, rax","cmovae rcx, rax",
             "mov rax, qword ptr [rbx + 8]","sub rdx, rcx"],
            ["xor eax, eax","cmp rdx, r14","cmovae rax, r14","sub rdx, rax",
             "mov rax, qword ptr [rbx + 8]"]])]:
        (j,n), = [(j,len(seq)) for seq in alternatives for j in range(len(lines))
                  if lines[j:j+len(seq)] == seq]
        lines[j:j+n] = [label]
        del addresses[j+1:j+n]
    return [(x[0],addresses.index(x[1])) if isinstance(x,tuple) else x for x in lines]


def match(targets, objects):
    selected = {}
    for a in [SIZE,TWIN,WORD,GET,HASH,FIND,WRITE,TREE,RING]:
        data = targets[a]
        ins = decode(a,data)
        direct = calls(ins)
        assert [i.operands[0].imm for i in direct] == edges.get(a,[])
        key = names[SIZE if a == TWIN else a]
        candidates = [k for k,(b,_) in objects.items() if key in k and
                      len(b) == len(data) - int(a in (SIZE,TWIN,WORD))]
        if a in selected:
            assert selected[a] in candidates
            candidates = [selected[a]]
        section, = candidates
        b, fields = objects[section]
        built = decode(0,b)
        assert len(calls(built)) == len(direct)
        for i, dest in zip(calls(built), edges.get(a,[])):
            symbol, = [s for o,t,v,s in fields if o == i.address+i.imm_offset and (t,v)==(4,-4)]
            k = symbol if symbol.startswith(".text.") else ".text."+symbol
            assert selected.setdefault(dest,k) == k
        mask = set()
        for off,kind,addend,sym in fields:
            assert kind in (2,4,9) and b[off:off+4] == bytes(4)
            mask.update(range(off,off+4))
        raw = sum(x==y for x,y in zip(data,b))
        if a in (SIZE,TWIN,WORD):
            assert reader(ins) == reader(built)
            assert [t for _,t,_,_ in fields] == [4,2,2,4,4,2,2,2,2,9]
            rip = [i.address+i.size+i.disp for i in ins
                   if any(op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP
                          for op in i.operands)]
            assert rip == [0x64fdaf8,0x64fda80,0x64fda80,0x64fdaf8,0x648c498,0x648c4c0,0x64df9f0]
            refs = [(v,s) for _,t,v,s in fields if t != 4]
            assert [v for v,s in refs] == [116,-4,-4,116,-4,-4,-4]
            assert len({s for v,s in refs[:4]}) == 1 and "EMPTY" in refs[0][1]
            assert "Once" in refs[-1][1]
            status = "CFG only"
        else:
            assert all(x==y or i in mask for i,(x,y) in enumerate(zip(data,b))), hex(a)
            status = "relocation-only" if mask else "raw"
        print(f"{a:x} {status} raw={raw}/{len(data)} fields={len(mask)}")
        if a != TWIN:
            print("hex",b.hex())
            for off,t,v,s in fields:
                print(f"RELA +{off:x} type={t} A={v} {s.split('.llvm.')[0]}")
        for i in ins:
            if i in direct or (a == GET and i.mnemonic in ('je','jne','jae','imul','pcmpeqb')) or (
                    a == SIZE and i.mnemonic in ('jno','cmovae','neg','jae','add')):
                print(f"{i.address:x} {i.mnemonic} {i.op_str}")
    return selected


if __name__ == "__main__":
    t = target()
    with tempfile.TemporaryDirectory(dir="work") as temp:
        obj = build(Path(temp))
    links = match(t,obj)
    # Same-size competing monomorphization. Require the get relocation to
    # select the one whose byte count argument is 20.
    alternate, = [b for k,(b,_) in obj.items() if names[HASH] in k
                  and k != links[HASH] and len(b) == len(t[HASH])]
    def count_arg(data):
        ins = decode(0,data)
        call, = calls(ins)
        arg = ins[ins.index(call)-2]
        assert arg.mnemonic == "mov" and arg.op_str.startswith("edx, ")
        return arg.operands[1].imm
    assert count_arg(obj[links[HASH]][0]) == count_arg(t[HASH]) == 20
    assert count_arg(alternate) == 16
    print("get relocation selects 20-byte key over 16-byte peer")
    for label, addr, pattern, change in [
        ("bucket stride",GET,bytes.fromhex("4869c098000000"),3),
        ("user key tail",GET,bytes.fromhex("66410f6e942490000000"),6),
        ("ring bound",SIZE,bytes.fromhex("483b5318"),3)]:
        original = t[addr]
        assert original.count(pattern)==1, label
        pos = original.index(pattern)+change
        bad = bytearray(original)
        bad[pos] ^= 1
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                match({**t,addr:bytes(bad)},obj)
        except AssertionError:
            print(f"rejected {label} at {addr+pos:x}")
        else:
            raise AssertionError(label)

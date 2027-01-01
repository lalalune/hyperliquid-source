"""Static #115 Hyper / futures-task / Tokio boundary. Run from repo root."""
import csv
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tarfile
import tempfile
import tomllib

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

items = Path("research/work-items")
net = Path("src/net-utils")
vendor = net / "vendor/futures-task-0.3.34"
node = Path("artifacts/node/115/hl-node")
sha = lambda x: hashlib.sha256(x).hexdigest()
data = node.read_bytes()
assert sha(data) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", sha(data))
for file in ["RE-002-node115-vendor-inventory/inventory.json",
             "RE-002-build-provenance/provenance-115.json"]:
    assert "futures-task" not in (items / file).read_text()
assert b"futures-task" not in data
assert b"z_forks/hyper-fork/" in data and b"z_vendor/futures-util/" in data
print("futures-task literal absent: inventory, provenance, ELF")

lock = items / "RE-002-i3929-hyper-fork-tls-tracing-log-census/harness/Cargo.lock"
packages = tomllib.loads(lock.read_text())["package"]
for name, version in [("futures-task","0.3.34"), ("futures-util","0.3.31"),
                      ("hyper","0.14.16"), ("tokio","1.53.1")]:
    pin, = [p for p in packages if (p["name"],p["version"]) == (name,version)]
    if name == "futures-task":
        archive = pin["checksum"]
files = {str(p.relative_to(vendor)):p.read_bytes() for p in sorted(vendor.rglob("*")) if p.is_file()}
tree = sha(b"".join(k.encode()+b"\0"+hashlib.sha256(files[k]).digest() for k in sorted(files)))
assert tree == "3ecf4e2d0c942418a440471494ce5da978f4a31e7b8bf32331ce77376d00dd58"
assert archive == "cd417de3d1d015fc3bfd2b1ea46dfc7bab72ef86f1cc7cc9c78e728b34a6d1fd"
for path in sorted((Path.home()/".cargo/registry/cache").glob("*/futures-task-0.3.34.crate")):
    assert sha(path.read_bytes()) == archive
    with tarfile.open(path) as t:
        assert files == {m.name.split("/",1)[1]:t.extractfile(m).read() for m in t if m.isfile()}
print("locked archive", archive, "vendor files", len(files), "tree", tree)
cmd = ["cargo","+1.95.0","tree","--locked","--offline","--features","peer-stream",
       "--prefix","none","--format","{p}|{f}","-i","futures-task"]
lines = subprocess.check_output(cmd,cwd=net,text=True).splitlines()
for line, name in zip(lines, ["futures-task v0.3.34","futures-util v0.3.31","net-utils "],strict=True):
    assert line.startswith(name)
    print(line.split(" (")[0], "features", line.split("|")[1] or "none")
assert lines[0].endswith("|")
assert "futures_util::{StreamExt, stream::unfold}" in (net/"src/tcp/peer.rs").read_text()
util = net/"vendor/futures-util-0.3.31/src"
assert "pub use futures_task::noop_waker;" in (util/"task/mod.rs").read_text()
assert "let noop_waker = crate::task::noop_waker();" in (util/"future/future/mod.rs").read_text()


def compile_task(out, features):
    args = ["rustc","+1.95.0","--crate-type","lib","--crate-name","futures_task",
            "--edition","2018","-O","--emit=obj","--target","x86_64-unknown-linux-gnu"]
    for f in features:
        args.extend(["--cfg",f'feature="{f}"'])
    subprocess.run(args+[vendor/"src/lib.rs","-o",out],check=True)
    with out.open("rb") as stream:
        obj = ELFFile(stream)
        def section(token):
            idx, = [i for i,s in enumerate(obj.iter_sections())
                    if s.name.startswith(".text._ZN12futures_task10noop_waker"+token+"17h")]
            return idx

        def refs(idx):
            rel = obj.get_section_by_name(".rela"+obj.get_section(idx).name)
            syms = obj.get_section(rel["sh_link"])
            result = []
            for r in rel.iter_relocations():
                sym = syms.get_symbol(r["r_info_sym"])
                assert sym["st_value"] == 0
                result.append((r["r_offset"],r["r_info_type"],r["r_addend"],sym["st_shndx"]))
            return result

        clone, noop = section("10noop_clone"), section("4noop")
        (pos,kind,addend,table), = refs(clone)
        assert (pos,kind,addend) == (3,2,-4)
        assert refs(table) == [(i*8,1,0,j) for i,j in enumerate([clone,noop,noop,noop])]
        bodies = tuple(obj.get_section(j).data() for j in (clone,noop))
        print("cfg",features or "none",*(b.hex() for b in bodies),
              "PC32@3 -4 -> table; R_X86_64_64@0,8,16,24 +0 -> clone,noop,noop,noop")
        return bodies


with tempfile.TemporaryDirectory(dir="work") as tmp:
    builds = [compile_task(Path(tmp)/"task.o", f) for f in [[],["alloc"],["std","alloc"]]]
    assert builds[0] == builds[1] == builds[2]

handle = node.open("rb")
elf = ELFFile(handle)
text = elf.get_section_by_name(".text")
delta = text["sh_addr"] - text["sh_offset"]
md = Cs(CS_ARCH_X86,CS_MODE_64)
md.detail = True
caller, rx, reg = 0x2ccd350, 0x2cce230, 0x5ce91b0
clone, noop = 0x2b92bf0, 0x2b92c00
owners = {caller:"try_recv",rx:"4recv",reg:"register_by_ref",clone:"noop_clone",
          noop:"::noop",0x2ccf590:"3pop",0x2c8fcf0:"Envelope",0x1680cab:"panic_in_cleanup"}
catalogue = Path("research/catalogue/byte-coverage.json").read_text()
rows = {}
ins = {}
with open("work/index/node-115-fde.tsv") as index:
    for row in csv.DictReader(index,delimiter="\t"):
        a = int(row["start_va"],16)
        if a not in owners:
            continue
        fde = int(row["fde_va"],16)
        cie, pc, size = struct.unpack_from("<IiI",data,fde+4)
        assert fde+4-cie == int(row["cie_va"],16)
        assert fde+8+pc == a and a+size == int(row["end_va"],16)
        assert row["section"] == ".text"
        body = data[a-delta:a-delta+size]
        i = catalogue.index('"start":'+str(a)+',')
        record = json.JSONDecoder().raw_decode(catalogue,catalogue.rindex('{"id"',0,i))[0]
        assert record["end"] == a+size and owners[a] in record["label"]
        assert record["target_body_sha256"] == sha(body)
        rows[a] = body
        ins.update({x.address:x for x in md.disasm(body,a)})
        print(hex(a),size,record["id"])
        if a == caller:
            assert data[fde+16] == 4 and data[fde+4-cie+9:fde+4-cie+15] == b'zPLR\0\x01'
            assert data[fde+4-cie+23:fde+4-cie+25] == bytes.fromhex("1b1b")
            lsda = fde+17+struct.unpack_from("<i",data,fde+17)[0]
            assert lsda == int(row["lsda_va"],16)
assert rows.keys() == owners.keys()

def rip(i):
    return i.address+i.size+i.operands[-1].mem.disp


def sequence(address, expected):
    start = address
    for op in expected.split("; "):
        x = ins[address]
        assert x.mnemonic+" "+x.op_str == op, (hex(address),x.op_str,op)
        address += x.size
    print(hex(start), expected)


def rejects(fn, value, label):
    try:
        fn(value)
    except AssertionError:
        print("rejected",label)
        return
    raise ValueError(label)


dyn = {}
for name in [".rela.dyn",".rela.plt"]:
    section = elf.get_section_by_name(name)
    symbols = elf.get_section(section["sh_link"])
    for off,info,add in struct.iter_unpack("<QQq",section.data()):
        dyn[off] = (info & 0xffffffff, symbols.get_symbol(info>>32).name if info>>32 else add)

# Compare unlinked bytes before resolving operands. No rewriting.
base = items/"RE-002-i3929-harness-same-extent-census"
record = json.loads((base/"census.json").read_text())["records"][1253]
assert record["source_build"] == "hft2" and record["start"] == caller
with (base/"bodies.bin").open("rb") as f:
    f.seek(record["source_offset"])
    source = f.read(record["source_body_len"])
target = rows[caller]
assert len(source) == len(target) == 297
assert sha(source) == record["source_body_sha256"] == "5650f1856887eed6d4f38f10a057bf27fb8b9e2369a6c009a533cff03f85932e"
assert sha(target) == record["target_body_sha256"] == "f5092aa9dc20b1d758c4079b8a122d29454d5fa30245d71f2405d9c3dd229634"
diff = [i for i,(a,b) in enumerate(zip(source,target)) if a != b]
print("try_recv source",sha(source),"target",sha(target),"raw differences",diff)
mask = set()
dest = []
for r in record["relocations"]:
    pos = r["offset"]
    assert r["width"] == 4 and r["addend"] == -4
    i, = [x for x in ins.values() if x.address+x.size == caller+pos+4]
    if r["kind"] == 4:
        assert i.mnemonic == "call" and i.imm_size == 4
        value = i.operands[0].imm
    else:
        assert r["kind"] in (2,9) and i.disp_size == 4
        value = rip(i)
    dest.append(value)
    mask.update(range(pos,pos+4))
    print("field",pos,"type",r["kind"],hex(i.address),i.mnemonic,hex(value),dyn.get(value,"direct"))
assert len(diff) == 26 and len(mask) == 28 and set(diff) <= mask
table = rip(ins[clone])
assert dest == [table,rx,0x64df508,0x64df508,0x2c8fcf0,0x63f0a50,0x64df4c0]
assert dyn[dest[2]] == (6,"memcpy") and dyn[dest[6]] == (8,0x1680cab)
plt, = md.disasm(data[dest[5]-delta:dest[5]-delta+6],dest[5])
assert plt.mnemonic == "jmp" and dyn[rip(plt)] == (7,"_Unwind_Resume")
c,n = builds[0]
assert rows[noop] == n and [i for i in range(len(c)) if rows[clone][i]!=c[i]] == [3,4,5,6]
print("clone",rows[clone].hex(),"table",hex(table),"PLT",hex(rip(plt)),dyn[rip(plt)])


def check_table(d):
    assert [d[table+i*8] for i in range(4)] == [(8,clone)]+[(8,noop)]*3


check_table(dyn)
print("RELATIVE slots", *(hex(dyn[table+i*8][1]) for i in range(4)))
rejects(check_table,{**dyn,table+24:dyn[table]},"drop RELATIVE redirected to clone")

sequence(0x2ccd36a,"mov qword ptr [rsp], rax; mov qword ptr [rsp + 8], 0; mov rax, rsp; mov qword ptr [rsp + 0x10], rax")
sequence(0x2ccd38d,"lea rdi, [rsp + 0x30]; lea rdx, [rsp + 0x10]; call 0x2cce230; mov r15, qword ptr [rsp + 0x140]; cmp r15, 4; jne 0x2ccd3b8")
for a in (0x2ccd3aa,0x2ccd3d8,0x2ccd45f):
    sequence(a,"mov rax, qword ptr [rsp]; mov rdi, qword ptr [rsp + 8]; call qword ptr [rax + 0x18]")
sequence(0x2ccd3b6,"jmp 0x2ccd3ea")
sequence(0x2ccd3e4,"cmp r15d, 3; jne 0x2ccd3f7; mov qword ptr [rbx + 0x110], 2")
sequence(0x2ccd40b,"mov edx, 0x110; mov rdi, r14; call r13")
sequence(0x2ccd426,"mov edx, 0x120; mov rdi, rbx; mov rsi, r14; call r13")
sequence(0x2ccd434,"mov qword ptr [rsp + 0x140], 2; mov rdi, r14; call 0x2c8fcf0")
for a in [0x2cce26a,0x2cce287,0x2cce2c1]:
    sequence(a,"mov r13, rdx")
sequence(0x2cce290,"mov rdx, r13")
for a,b in [(0x2cce2ec,0x2cce304),(0x2cce324,0x2cce33c)]:
    sequence(a,"call 0x2ccf590; mov rax, qword ptr [rsp + 0x128]; cmp rax, 3; je 0x2cce352; cmp eax, 4; jne 0x2cce364")
    assert ins[b-2].address+ins[b-2].size == b
sequence(0x2cce304,"lea rdi, [rbp + 0x100]; mov rsi, qword ptr [r13]")
assert ins[0x2cce30f].mnemonic == "call"
assert dyn[rip(ins[0x2cce30f])] == (8,reg)
print("register_by_ref GOT",hex(rip(ins[0x2cce30f])),hex(reg))
sequence(0x2cce33c,"cmp byte ptr [rbp + 0x1b8], 1; jne 0x2cce3ba; mov rax, qword ptr [rbp + 0x1c0]; cmp rax, 1; ja 0x2cce3ba")
sequence(0x2cce357,"mov qword ptr [rax + 0x110], 3")
sequence(0x2cce3bf,"mov qword ptr [rax + 0x110], 4")
sequence(0x5ce91be,"mov ecx, 1; xor eax, eax; lock cmpxchg qword ptr [rdi + 0x10], rcx; cmp rax, 2; je 0x5ce9212; test rax, rax; jne 0x5ce9263")
sequence(0x5ce91dd,"mov rax, qword ptr [rsi]; mov rdi, qword ptr [rsi + 8]; call qword ptr [rax]; mov r12, qword ptr [rbx]; mov r15, qword ptr [rbx + 8]; mov qword ptr [rbx], rax; mov qword ptr [rbx + 8], rdx")
sequence(0x5ce9212,"mov rax, qword ptr [rsi]; mov rdi, qword ptr [rsi + 8]; call qword ptr [rax + 0x10]")


def cleanup(buf):
    assert buf[:5] == bytes.fromhex("ff9b190115")
    it = iter(buf[5:5+buf[4]])
    def uleb():
        value = 0
        for shift in range(0,35,7):
            b = next(it)
            value |= (b & 127)<<shift
            if b < 128:
                return value
        raise ValueError("ULEB")
    entries = [tuple(uleb() for _ in range(4)) for _ in range(4)]
    assert next(it,None) is None
    assert entries == [(61,15,268,0),(76,204,0,0),(280,3,291,1),(283,14,0,0)]
    for pc,pad,act in [(0x2ccd397,0x2ccd45c,0),(0x2ccd468,0x2ccd473,1)]:
        assert any(caller+s <= pc < caller+s+n and caller+p == pad and action == act
                   for s,n,p,action in entries)
    print("LSDA",hex(lsda),buf.hex(),entries)


raw = bytearray(data[lsda:lsda+26])
cleanup(raw)
raw[7] ^= 1
rejects(cleanup,raw,"LSDA poll landing pad shifted by one")
handle.close()

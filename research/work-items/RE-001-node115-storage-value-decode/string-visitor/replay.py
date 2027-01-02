"""Static target plus synthetic inputs to the independent Rust example."""
import contextlib
import io
import json
import runpy
import struct
import subprocess
from pathlib import Path
from elftools.elf.elffile import ELFFile

here = Path(__file__).resolve().parent
prior = here.parent / "storage-error-display"
log = io.StringIO()
with contextlib.redirect_stdout(log):
    old = runpy.run_path(str(prior / "replay.py"))
if not (log.getvalue() == (prior / "comparison.txt").read_text()):
    raise AssertionError()
read, frames, slots, sha, cs, crate = (old[k] for k in
    ("read", "frames", "slots", "sha", "cs", "crate"))
print("node115", sha(old["raw"]), "prior display PASS")
ops = {}
for va, ranges in {
    0x3151e90: [(0x315237d,0x3152397),(0x3152499,0x31524b3),(0x31525b1,0x3152614)],
    0x431eef0: [], 0x452a050: [], 0x5c4f100: [], 0x5c3ed40: [],
    0x5c4f380: [(0x5c4f380,0x5c4f397),(0x5c4f590,0x5c4f5cd)],
    0x5c3ee30: [(0x5c3ef0f,0x5c3ef49)]
}.items():
    end = frames[va]["end"]
    body = read(va,end-va)
    print("FDE",hex(frames[va]["fde"]),hex(va),hex(end),sha(body))
    ins = {i.address:i for i in cs.disasm(body,va)}
    for a,b in ranges or [(va,end)]:
        while a < b:
            i = ops[a] = ins[a]
            print(hex(a),i.bytes.hex(),(i.mnemonic+" "+i.op_str).rstrip())
            a += i.size
        if not (a == b):
            raise AssertionError()

def rel(pc):
    i = ops[pc]
    return pc+i.size+struct.unpack("<i",i.bytes[-4:])[0]

for pc,dst in [(0x31524a6,0x431eef0),(0x31525cd,0x2f7fe90),(0x3152607,0x30273d0),
               (0x431ef15,0x6485b08),(0x431ef41,0x452a050),(0x431ef59,0x3046740),
               (0x5c4f5a3,0x5c4f100),(0x5c3ef1f,0x5c3ed40)]:
    if not (rel(pc)==dst):
        raise AssertionError()
if not (slots[0x6485b20]==0x43513c0):
    raise AssertionError()
if not (ops[0x31525e5].op_str=="byte ptr [r15 + 8], 7"):
    raise AssertionError()
if not (ops[0x431ef02].op_str=="byte ptr [rsp + 0x18], 5"):
    raise AssertionError()
for table,index,dest in [(rel(0x5c4f387),5,0x5c4f590),(0x944260,7,0x5c3ef0f)]:
    raw = read(table+4*index,4)
    print("dispatch",hex(table),index,raw.hex(),hex(dest))
    if not (table+struct.unpack("<i",raw)[0]==dest):
        raise AssertionError()
if not (slots[rel(0x431ef2b)]==0x5c4f380):
    raise AssertionError()
literals = {}
for pc,value in [(0x431ef4d,b'\x0einvalid type: \xc0\x0b, expected \xc0\0'),
                 (0x5c4f5b6,b'\x07string \xc0\0'),
                 (0x5c3ef32,b'!string found to be invalid utf8: \xc0\0'),
                 (0x5c3ed83,b'\x1ainvalid utf-8 sequence of \xc0\x12 bytes from index \xc0\0'),
                 (0x5c3edb2,b'*incomplete utf-8 byte sequence from index \xc0\0')]:
    literals[pc] = read(rel(pc),len(value))
    if not (literals[pc]==value):
        raise AssertionError()
    print(hex(rel(pc)),value.hex(),value)
rows = {r["start"]:r for r in json.loads(Path("research/byte-windows/dep-rust-core-01.json").read_text())["windows"]}
def core(pc):
    slot = rel(pc)
    va = slots[slot]
    row = rows[va]
    src = row["source"]
    length = src.get("length",row["end"]-va)
    if not (row["end"]==frames[va]["end"]==va+length):
        raise AssertionError()
    with open(src["path"],"rb") as f:
        f.seek(src["offset"])
        body = f.read(length)
    if not (body==read(va,length) and sha(body)==row["target_body_sha256"]==src["body_sha256"]):
        raise AssertionError()
    print(hex(pc),hex(slot),hex(va),len(body),sha(body),row["label"])
    return row["label"].split()[-1]
names = {p:core(p) for p in (0x315237d,0x5c4f10d,0x5c3ed5f,0x5c3ed70,0x5c3ed8f,0x5c3ed9f,0x5c3edbe)}

example = crate/"examples/string_result.rs"
print("source",sha(example.read_bytes()))
work = Path("work/i3918")
lib = work/"libstorage.rlib"
def rust(*args):
    subprocess.run(["rustc","+1.95.0","--edition=2021","-O",*args],check=True)
rust("--crate-name","node115_storage_value_decode","--crate-type","rlib",crate/"lib.rs","-o",lib)
def build():
    obj = work/"string.o"
    rust("-C","relocation-model=pie","--emit=obj","--extern",f"node115_storage_value_decode={lib}",example,"-o",obj)
    return obj.read_bytes()
raw = build()
if not (raw==build()):
    raise AssertionError()
print("two identical objects",sha(raw))
elf = ELFFile(io.BytesIO(raw))
syms = elf.get_section_by_name(".symtab")
def refs(section):
    table = elf.get_section_by_name(".rela"+section.name)
    for r in table.iter_relocations():
        sym = syms.get_symbol(r["r_info_sym"])
        yield r,sym
caller, = [s for s in elf.iter_sections() if s.name.startswith(".text.") and "string_payload" in s.name]
for kind,va in [("Debug",0x5c4f100),("Display",0x5c3ed40)]:
    r,s = [(r,s) for r,s in refs(caller) if s["st_shndx"]!="SHN_UNDEF" and kind in elf.get_section(s["st_shndx"]).name][0]
    if not (r["r_info_type"]==2 and r["r_addend"]==-4):
        raise AssertionError()
    section = elf.get_section(s["st_shndx"])
    code = section.data()
    target = read(va,frames[va]["end"]-va)
    print("caller PC32",hex(r["r_offset"]),section.name,len(code),code.hex(),len(target),target.hex())
    sym, = [x for x in syms.iter_symbols() if x["st_shndx"]==s["st_shndx"] and x["st_info"]["type"]=="STT_FUNC"]
    if not (sym["st_size"]==len(code)):
        raise AssertionError()
    if kind=="Debug":
        (r,s), = refs(section)
        if not ((r["r_offset"],r["r_info_type"],r["r_addend"])==(15,9,-4)):
            raise AssertionError()
        if not (s.name==names[0x5c4f10d] and code[15:]==bytes(4)):
            raise AssertionError()
        linked = code[:15]+struct.pack("<i",rel(0x5c4f10d)-va-19)
        if not (linked==target):
            raise AssertionError()
        for j in range(len(target)):
            bad = bytearray(target)
            bad[j] ^= 1
            if not (linked!=bad):
                raise AssertionError()
        print("debug raw",sum(a==b for a,b in zip(code,target)),"resolved",len(linked),"bit controls",len(target))
    else:
        if not (len(code)==130 and len(target)==137):
            raise AssertionError()
        for (r,s),pc in zip(refs(section),[0x5c3ed5f,0x5c3ed70,0x5c3ed83,0x5c3ed8f,0x5c3ed9f,0x5c3edb2,0x5c3edbe],strict=True):
            if not (r["r_addend"]==-4):
                raise AssertionError()
            print("display",hex(r["r_offset"]),hex(pc),s.name)
            if pc in literals:
                data = elf.get_section(s["st_shndx"]).data()[s["st_value"]:s["st_value"]+s["st_size"]]
                print(data)
                if not (r["r_info_type"]==2 and data==literals[pc]):
                    raise AssertionError()
            else:
                if not (r["r_info_type"]==9):
                    raise AssertionError()
                if not (s.name==names[pc] or ("impj" in s.name and "impy" in names[pc])):
                    raise AssertionError()

def expected(data):
    try:
        text = data.decode("utf8")
    except UnicodeDecodeError as e:
        if len(data)==32:
            return str(list(reversed(struct.unpack(">4Q",data))))
        prefix = literals[0x5c3ef32][1:-2].decode()
        if e.reason=="unexpected end of data":
            return prefix+literals[0x5c3edb2][1:-2].decode()+str(e.start)
        a,b,_ = literals[0x5c3ed83].split(b"\xc0")
        return prefix+a[1:].decode()+str(e.end-e.start)+b[1:].decode()+str(e.start)
    a,b,_ = literals[0x431ef4d].split(b"\xc0")
    return (a[1:]+literals[0x5c4f5b6][1:-2]).decode()+json.dumps(text,ensure_ascii=False)+b[1:].decode()+"256 bits of binary data in big endian order"

cases = [b'',b'quote"\\\n\t\r', "€😀".encode()]
for n in (0,1,30,31,32,255,256):
    for tail in [b'\xe0',b'\xed\xa0',b'\xf0\x90',b'\xf0\x90\x80',b'\xf0\x90\x80!',b'\xe1\x80!',b'\xc0',b'\xff',b'!']:
        cases.append(b'x'*n+tail)
cases += [b'a'*i+b'\xff'+b'b'*(31-i) for i in range(32)]
cases = list(dict.fromkeys(cases))
def run(inputs):
    fixture = ''.join(x.hex()+'\n' for x in inputs).encode()
    answers = [expected(x) for x in inputs]
    for flags in ([],["--release"]):
        result = subprocess.check_output(["cargo","+1.95.0","run","--quiet","--offline","--locked",
            "--manifest-path",str(crate/"Cargo.toml"),"--example","string_result",*flags],input=fixture)
        actual = result.decode().splitlines()
        for x,a,b in zip(inputs,actual,answers,strict=True):
            if not (a==b):
                raise AssertionError((x,a,b))
        print(flags,len(actual),sha(fixture),sha(result))
    for x in (b'\xe1\x80!',b'\xf0\x90',b'x'*32,b'x'*31+b'\xff'):
        print(x.hex(),expected(x))
    for a,b in [('index 0','index 1'),('of 2 bytes','of 1 bytes'),('invalid type','invalid length')]:
        count = sum(s.replace(a,b)!=s for s in actual)
        if not (count>0):
            raise AssertionError()
        print('rejected output mutation',a,b,count)
run(cases)

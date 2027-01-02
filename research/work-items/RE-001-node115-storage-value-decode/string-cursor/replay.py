"""Trace fresh string markers statically and compare synthetic cursor results."""
import contextlib
import io
from pathlib import Path
import runpy
import struct
import subprocess

here = Path(__file__).resolve().parent
prior = here.parent/"string-visitor"
log = io.StringIO()
with contextlib.redirect_stdout(log):
    prev = runpy.run_path(str(prior/"replay.py"))
if not (log.getvalue()==(prior/"comparison.txt").read_text()):
    raise AssertionError()
read,frames,cs,sha,expected,crate = (prev[k] for k in
    ("read","frames","cs","sha","expected","crate"))
print("node115",sha(prev["old"]["raw"]),"prior replay OK")
source = crate/"examples/string_cursor.rs"
print("source",sha(source.read_bytes()))
start = 0x3151e90
end = frames[start]["end"]
if not (end==0x31526a2):
    raise AssertionError()
body = read(start,end-start)
print("FDE",hex(frames[start]["fde"]),hex(start),hex(end),sha(body))
ins = {i.address:i for i in cs.disasm(body,start)}
for a,b in [(0x3151e9f,0x3151f28),(0x3152142,0x315214b),(0x31521c2,0x315222d),
            (0x3152311,0x3152397),(0x3152424,0x315243e)]:
    while a<b:
        i = ins[a]
        print(hex(a),i.bytes.hex(),(i.mnemonic+" "+i.op_str).rstrip())
        a += i.size
    if not (a==b):
        raise AssertionError()
for m,dest in enumerate([0x31521f7,0x31521c2,0x3152212],0xd9):
    table = 0x6b0dc0
    entry = read(table+4*m,4)
    if not (table+struct.unpack("<i",entry)[0]==dest):
        raise AssertionError()
    print(hex(m),entry.hex(),hex(dest))
facts = {0x3151f07:"and r8b, 0x1f",0x3151f0d:"jb 0x3152142",
         0x3152146:"jmp 0x3152341",0x31521ce:"jae 0x3152311",
         0x31521fe:"je 0x31521e3",0x315221e:"jae 0x315232d",
         0x31521db:"mov qword ptr [rsi + 0x18], 0",
         0x3152318:"rol dx, 8",0x3152337:"bswap eax",
         0x3152346:"jae 0x315235f",0x315236a:"mov qword ptr [rsi + 0x10], rax",
         0x315236e:"mov qword ptr [rsi + 0x18], rcx"}
def check(data):
    for pc,fact in facts.items():
        i = next(cs.disasm(data[pc-start:],pc,count=1))
        if not (i.mnemonic+" "+i.op_str==fact):
            raise AssertionError()
check(body)
for pc in facts:
    bad = bytearray(body)
    bad[pc-start]=0x90
    try:
        check(bytes(bad))
    except AssertionError:
        print("rejected nop",hex(pc))
    else:
        raise AssertionError(pc)

# Construct expected boundaries from separate header, payload and suffix.
cases = {b'':"0|MissingMarker"}
for m in range(256):
    if not (0xa0<=m<=0xbf or 0xd9<=m<=0xdb):
        cases[bytes([m,0x20,0xff])] = "0|outside"
for code,fmt in [(None,None),(0xd9,">B"),(0xda,">H"),(0xdb,">I")]:
    if fmt:
        width = struct.calcsize(fmt)
        for i in range(width):
            cases[bytes([code])+b'\xff'*i] = f"{1+i}|Length"
    for n in [*range(66),255,256,257,65535,65536,0xffffffff]:
        if fmt is None:
            if n>31:
                continue
            head = bytes([0xa0+n])
        else:
            if n>=1<<(8*width):
                continue
            head = bytes([code])+struct.pack(fmt,n)
        if n:
            for avail in sorted({0,min(7,n-1)}):
                cases[head+b'x'*avail]=f"{len(head)}|Payload"
        if n>257:
            continue
        for value in [b'x'*n,b'\xff'*n,(b'x'*n+b'\xf0\x90')[-n:] if n else b'']:
            for suffix in [b'',b'\xd9\x20'+b'\xff'*32]:
                cases[head+value+suffix] = f"{len(head)+n}|{expected(value)}"

fixture = ''.join(x.hex()+'\n' for x in cases).encode()
def validate(lines):
    for (x,answer),line in zip(cases.items(),lines,strict=True):
        if not (line==answer):
            raise AssertionError((x[:12],line[:120],answer[:120]))
for flags in ([],["--release"]):
    result = subprocess.check_output(["cargo","+1.95.0","run","--quiet","--offline","--locked",
        "--manifest-path",str(crate/"Cargo.toml"),"--example","string_cursor",*flags],input=fixture)
    validate(result.decode().splitlines())
    print(flags,len(cases),sha(fixture),sha(result))
for x in (b'\xa0',b'\xa2x',b'\xa1\xff',b'\xda\xff',b'\xdb'+b'\xff'*4+b'x'*7,b'\xd9\x20'+b'\xff'*32):
    print(x.hex(),cases[x])

# Recompile temporary Rust variants, keeping target and checkout unchanged.
import tempfile
with tempfile.TemporaryDirectory(dir="work") as tmp:
    root = Path(tmp)
    (root/"string_result.rs").write_bytes((crate/"examples/string_result.rs").read_bytes())
    for pattern,replacement in [("marker & 31","marker & 15"),("from_be_bytes","from_le_bytes"),
                                ("*input = suffix;","let _ = suffix;"),
                                ("&rest[rest.len()..]","rest"),
                                ("*input = body;","let _ = body; *input = rest;")]:
        text = source.read_text()
        if not (text.count(pattern)==1):
            raise AssertionError()
        changed = root/source.name
        changed.write_text(text.replace(pattern,replacement))
        exe = root/"mutant"
        subprocess.run(["rustc","+1.95.0","--edition=2021","--extern",
                        "node115_storage_value_decode=work/i3918/libstorage.rlib",
                        changed,"-o",exe],check=True)
        lines = subprocess.check_output([exe],input=fixture).decode().splitlines()
        count = sum(a!=b for a,b in zip(lines,cases.values(),strict=True))
        if not (count):
            raise AssertionError()
        print(pattern,replacement,"mismatches",count)

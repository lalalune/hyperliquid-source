"""Check packet completion through the first cold-path divergence."""
import runpy
import struct
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).resolve().parent
h = runpy.run_path(str(root.parent/"scope-release-5ce8660"/"replay.py"))
edge, slot, window = [h[k] for k in ("edge", "slot", "window")]
a = 0x5cfc3e0
edge(0x5ce83a2,a)
edge(0x5ce83b8,0x64ecc50)
slot(0x64ecc50,0x5ce8660)
data = h["body"](a,0x5cfc54e,"rsc")
for addr,dest in [(0x64df4a0,0x635de30),(0x64e06b8,"syscall@GLIBC_2.2.5"),
                  (0x64dfe88,0x5bb19f0),(0x64dfe90,0x6500090),(0x64e02e8,0x5c9b050)]:
    slot(addr,dest)
edge(0x5cfc52c,0x64e02e8)
for site,addr in [(0x5cfc4f1,0x64dfe90),(0x5cfc50e,0x94dbcb)]:
    i = next(h["md"].disasm(window(site,15),site))
    if not (i.address+i.size+i.operands[1].mem.disp == addr):
        raise AssertionError()
message = b"fatal runtime error: thread result panicked on drop, aborting\n"
if not (window(0x94dbcb,len(message)) == message):
    raise AssertionError()
print("diagnostic",hex(0x94dbcb),message.hex())
with tempfile.TemporaryDirectory() as tmp:
    exe = Path(tmp)/"tests"
    subprocess.run(["rustc","--edition=2021","--test","notify.rs","-o",exe],cwd=root,check=True)
    if not ("1 passed; 0 failed" in subprocess.check_output([exe],text=True)):
        raise AssertionError()
    print("480 synthetic paths passed")
obj = h["build"]("../scope-notify-5cfc3e0/notify.rs",["-Cllvm-args=-inline-cold-callsite-threshold=90"])
initial = obj.get_section_by_name(".text.notify").data()
print("object",len(initial),initial.hex(),"target",len(data),data.hex())
cut = 0x5cfc4f1-a
if not (len(initial) != len(data)):
    raise AssertionError()
placed = bytearray(initial[:cut])
rel = obj.get_section_by_name(".rela.text.notify")
symbols = obj.get_section(rel["sh_link"])
spec = [(0x62,"release",0x64df4a0),(0xc7,"syscall",0x64e06b8),
        (0xf6,"release",0x64df4a0),
        (0x107,"_RNvNvNtCsjrHSEGnQ3l9_3std9panicking12catch_unwind7cleanup",0x64dfe88)]
for r,(off,name,addr) in zip((r for r in rel.iter_relocations() if r["r_offset"]<cut),spec,strict=True):
    if not ((r["r_offset"],r["r_info_type"],r["r_addend"],symbols.get_symbol(r["r_info_sym"]).name)==(off,9,-4,name)):
        raise AssertionError()
    print(off,9,-4,name,hex(addr))
    edge(a+off-2,addr)
    struct.pack_into("<i",placed,off,addr-a-off-4)
if not (initial[cut:cut+2] == b"\x48\x8d" and data[cut:cut+2] == b"\x48\x8b"):
    raise AssertionError()
h["controls"](placed,data[:cut])
print("prefix raw",sum(x==y for x,y in zip(initial[:cut],data)),"placed",cut,"masks 0")
if not ("0072ed48 " in next(l for l in h["frames"].splitlines() if "pc=0000000005cfc3e0.." in l)):
    raise AssertionError()
field = h["target"].get_section_by_name(".eh_frame")["sh_addr"]+0x72ed48+17
if not (window(field-1,1)==b"\x04"):
    raise AssertionError()
table = field+struct.unpack("<i",window(field,4))[0]
lsda = window(table,40)
other = obj.get_section_by_name(".gcc_except_table.notify").data()
print("LSDA",hex(table),lsda.hex(),"object",other.hex())
if not (lsda != other and lsda[:5] == bytes.fromhex("ff9b250116")):
    raise AssertionError()
if not (other[:5] == bytes.fromhex("ff9b29011c")):
    raise AssertionError()
if not (lsda[5:10] == bytes.fromhex("3505cb0105")):
    raise AssertionError()
h["controls"](other[5:10],lsda[5:10])
caller = window(0x5ce8398,0x20)
print("packet slot handoff",caller.hex())
if not ([(i.mnemonic,i.op_str) for i in h["md"].disasm(caller,0x5ce8398)] == [
    ("mov","rbx, qword ptr [rdi]"),("lea","r15, [rbx + 0x10]"),("mov","rdi, r15"),
    ("call","0x5cfc3e0"),("mov","rax, qword ptr [r15]"),("test","rax, rax"),
    ("je","0x5ce83be"),("lock dec","qword ptr [rax]"),("jne","0x5ce83be"),("mov","rdi, r15")]):
    raise AssertionError()
for path,definitions in [
    ("x86_64-linux-gnu/asm/unistd_64.h",["__NR_futex 202"]),
    ("linux/futex.h",["FUTEX_WAKE 1","FUTEX_PRIVATE_FLAG 128",
                      "FUTEX_WAKE_PRIVATE (FUTEX_WAKE | FUTEX_PRIVATE_FLAG)"])]:
    lines = [" ".join(l.split()) for l in (Path("/usr/include")/path).read_text().splitlines()]
    for definition in definitions:
        if not ("#define "+definition in lines):
            raise AssertionError()
        print(path,definition)

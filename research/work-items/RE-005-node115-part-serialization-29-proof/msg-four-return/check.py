"""Compare reader call order for each reachable normal Msg 2 and 4 outcome."""
import runpy
from pathlib import Path

body = runpy.run_path(str(Path(__file__).resolve().parents[1] / "msg-four-body/check.py"))
b = body["b"]
md = b["md"]
start = 0x2b6aea0
target = {i.address:i for i in md.disasm(b["caller"],start)}
assert sum(i.size for i in target.values()) == len(b["caller"])
section = b["compiled"]("decode_msg_step")
obj = {i.address:i for i in md.disasm(section.data(),0)}
roles = {b["symbol"](key).name:name for name,key in
         [("prefix","decode_msg_prefix"),("tail","decode_row_tail"),
          ("four","decode_msg_four_body"),("two","decode_header_2cdc130")]}
roles["memcpy"] = "copy"
calls = {}
for off,k,s,a in b["fields"](section):
    assert (k,a,obj[off-2].size) == (9,-4,6)
    calls[off-2] = roles[s.name]
    print(hex(off-2),s.name)
direct = {0x2cd7830:"tail",0x2e41ae0:"four",0x2cdc130:"two"}
assert target[0x2b6aeb7].op_str == "r12, 0x8000000000000001"
assert obj[0x134].op_str == "rcx, 0x8000000000000001"
assert obj[0x2d].op_str == "ebp, dword ptr [rsp + 0xd0]"
for code,sites in [(target,[0x2b6b072,0x2b6b0cc,0x2b6b109,0x2b6b167]),(obj,[0x64,0x11a])]:
    for pc in sites:
        assert (code[pc].mnemonic,code[pc].op_str) == ("mov","rsi, r14")


def walk(code,tag,error,native):
    pc = b["destinations"][tag] if native else 0
    seen = set()
    events = []
    # Equality at each comparison, conditioned on the selected return.
    flags = {
        0x2b6b08e:("dword ptr [rsp + 0x40], 1",error=="tail"),
        0x2b6b0ed:("rax, r12",error=="body"),
        0x2b6b125:("dword ptr [rsp + 0x40], 1",error=="tail"),
        0x2b6b18d:("r10, rcx",error=="body"),
        0x29:("al, 0x12",error!="prefix"),
        0x4b:("ebp, 2",tag==2),0x50:("ebp, 4",tag==4),
        0x6d:("dword ptr [rsp + 0xb8], 1",error=="tail"),
        0x11d:("ebp, 4",tag==4),0x158:("rax, rcx",error=="body"),
        0x27a:("r14, 2",error=="body")}
    while True:
        assert pc not in seen
        seen.add(pc)
        i = code[pc]
        pc += i.size
        if i.mnemonic=="ret":
            break
        if i.mnemonic=="call":
            events.append(direct[i.operands[0].imm] if native else calls[i.address])
        if i.mnemonic=="cmp":
            expected,eq = flags[i.address]
            assert i.op_str==expected
        if i.mnemonic.startswith("j"):
            assert i.mnemonic in ("jmp","je","jne")
            if i.mnemonic=="jmp" or eq==(i.mnemonic=="je"):
                pc = i.operands[0].imm
    if native:
        assert i.address==0x2b6b06c
        if error:
            assert {0x2b6b051,0x2b6b055} <= seen and 0x2b6b902 not in seen
        else:
            assert {0x2b6b8d7,0x2b6b902} <= seen and 0x2b6b055 not in seen
        if tag==4:
            assert (0x2b6b3c1 in seen)==bool(error)
            assert (0x2b6b663 in seen)==(not error)
    return events,seen


def compare(code,compiled):
    visited = set()
    covered = set()
    for tag in range(7):
        for error in (["prefix","tail","body",None] if tag in (2,4) else ["prefix",None]):
            events,seen = walk(compiled,tag,error,False)
            covered |= seen
            if tag not in (2,4) or error=="prefix":
                assert events==["prefix"]
                continue
            native,path = walk(code,tag,error,True)
            visited |= path
            assert native==["tail"]+([] if error=="tail" else [{2:"two",4:"four"}[tag]])
            assert events==["prefix"]+native+(["copy"] if tag==2 and not error else [])
    assert covered == set(compiled)
    return visited


for pc,op,args in [(0x2b6b663,"add","r12, 3"),(0x2b6b051,"add","r12, 6"),
                   (0x2b6b902,"mov","qword ptr [rbx], r12"),
                   (0x2b6b055,"mov","qword ptr [rbx], r12")]:
    assert (target[pc].mnemonic,target[pc].op_str)==(op,args)
visited = compare(target,obj)
for pc in sorted(visited):
    b["dump"](pc,target[pc].bytes)
print("visited target union",len(visited),"compiled",len(obj))
for tag in (2,4):
    for failure in ("tail","body",None):
        print(tag,failure,walk(target,tag,failure,True)[0],walk(obj,tag,failure,False)[0])
for code,sites in [(target,[0x2b6b075,0x2b6b093,0x2b6b0cf,0x2b6b0f0,
                            0x2b6b0ff,0x2b6b686,0x2b6b10c,0x2b6b16a]),
                   (obj,[0x4b,0x50,0x11d,0x15b])]:
    for site in sites:
        data = code[site].bytes.copy()
        data[-1] ^= 1
        edited = {**code,site:next(md.disasm(data,site))}
        try:
            compare(edited,obj) if code is target else compare(target,edited)
        except (AssertionError,KeyError):
            print(hex(site),"corruption rejected")
        else:
            raise AssertionError(site)

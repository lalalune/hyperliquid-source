"""Check the decision graphs of both unequal filter extents, without executing them."""
from itertools import product
import json

from proof import HERE, Target, require, sha


def decisions(t, address, body, source):
    code = t.disassemble(address,body)
    by_offset = {i.address-address:i for i in code}

    def at(off, mnemonic, operands):
        ins = by_offset[off]
        require((ins.mnemonic,ins.op_str)==(mnemonic,operands), hex(ins.address))

    # Same input references and output copy, even before any normalization.
    for off, slot, stack in [(0x36,0x20,"rsp"), (0x3e,0x28,"rsp + 0x50"),
                             (0x47,0x30,"rsp + 0x48")]:
        at(off,"mov",f"rax, qword ptr [rsi + {slot:#x}]")
        at(off+4,"mov",f"qword ptr [{stack}], rax")
    at(0x60,"lea","rax, [rsp + 0x88]")
    at(0x6f,"movups","xmmword ptr [r14 + 0x10], xmm1")
    at(0x74,"movups","xmmword ptr [r14], xmm0")
    at(0x78,"add","r14, 0x20")
    at(0xa2,"add","rbp, 0x20")
    at(0x10f if source else 0x10a,"test","al, al")
    at(0x140 if source else 0x145,"mov","r13, qword ptr [rsp + 0xa0]")
    drop = 0x203 if source else 0x210
    at(drop,"mov","rsi, qword ptr [rsp + 0x88]")
    # Every explicit branch from the is_file result to row disposal. Both
    # marker capacity cases rejoin the same path. No hidden early exit.
    jumps = [(i.address-address,i.mnemonic,i.operands[0].imm-address) for i in code
             if 0x10a<=i.address-address<drop and i.mnemonic.startswith("j")]
    if source:
        expected = [(0x111,"je",0x130),(0x116,"je",0x60),(0x127,"jmp",0x60),
                    (0x133,"je",0x140),(0x151,"jae",0x1e7),(0x1e9,"je",drop),
                    (0x1f3,"jae",drop),(0x1fd,"jbe",0x60)]
        at(0x148,"mov","al, 1")
        at(0x14a,"mov","rcx, qword ptr [rsp]")
        at(0x14e,"cmp","r13, qword ptr [rcx]")
        at(0x1e4,"setae","al")
        at(0x1e7,"test","al, al")
        bounds = [(0x1dd,"rsp"),(0x1eb,"rsp + 0x50"),(0x1f5,"rsp + 0x48")]
    else:
        expected = [(0x10c,"je",0x130),(0x116,"je",0x60),(0x127,"jmp",0x60),
                    (0x138,"je",0x145),(0x154,"jae",0x1e0),(0x1e8,"jae",drop),
                    (0x1f1,"jb",drop),(0x1fb,"jbe",0x60)]
        bounds = [(0x14d,"rsp"),(0x1e0,"rsp + 0x50"),(0x1ea,"rsp"),(0x1f3,"rsp + 0x48")]
    require(jumps==expected, jumps)
    for off, stack in bounds:
        at(off,"mov",f"rax, qword ptr [{stack}]")
        at(off+by_offset[off].size,"cmp","r13, qword ptr [rax]")
    return jumps


def outcome(jumps, marked, empty, h, lo, end, cap, source):
    # Boolean conditions in the verified order above. The warning does
    # not modify the captured bounds in this model.
    if marked:
        return jumps[1 if empty else 2][2] == 0x60, False
    warn = h < lo
    if source:
        valid = h >= lo if warn else True
        take = valid and h < end and h <= cap
    else:
        take = not (h >= end or h < lo) and h <= cap
    return take, warn


def main():
    t = Target()
    row = json.loads((HERE/"compiled.json").read_bytes())["records"][0]
    start = row["start"]
    native = t.body(start)
    off = row["source_offset"]
    local = (HERE/"bodies.bin").read_bytes()[off:off+row["source_length"]]
    require(sha(local)==row["source_body_sha256"] and sha(native)==row["target_body_sha256"],
            "different bytes")
    a = decisions(t,start,native,False)
    b = decisions(t,0,local,True)
    n = 0
    limits = [0,1,2,2**63-1,2**63,2**64-2,2**64-1]
    for case in product((False,True),(False,True),limits,limits,limits,limits):
        require(outcome(a,*case,False)==outcome(b,*case,True),case)
        n += 1
    print("Equal modeled selection and warning on",n,"cases. Native branches",a,"probe",b)
    for address,body,source,offset in [(start,native,False,0x10c),(start,native,False,0x1fc),
                                        (0,local,True,0x111),(0,local,True,0x1fe)]:
        mutated = bytearray(body)
        mutated[offset] ^= 1
        try:
            decisions(t,address,mutated,source)
        except ValueError:
            continue
        raise AssertionError("changed marker or maximum condition accepted")
    print("Rejected four inverted conditions")


if __name__ == "__main__":
    main()

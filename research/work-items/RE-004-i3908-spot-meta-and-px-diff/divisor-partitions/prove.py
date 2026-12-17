"""RE-004. Static partition certificates for the two spot scale FDEs."""
from pathlib import Path
import json
import sys
import tempfile
from collections import Counter

import capstone as cs

here = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, str(here.parent/"spot-divisor-native"))
import check
from check import elf

md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
limit = 1 << 64


def ladder(body, native):
    # Match whole basic blocks. Associate each lower partition with the
    # constant at its exit, following forward edges to the common join.
    end = 0x175 if native else 0x16e
    code = {i.address:i for i in md.disasm(body[31:end],31)}
    used = set()

    def block(pc, ops):
        values = []
        for spec in ops.split(";"):
            i = code[pc]
            used.add(pc)
            text = (i.mnemonic+" "+i.op_str).strip()
            if spec.endswith("#"):
                assert text.startswith(spec[:-1]) and i.operands[-1].type == cs.x86.X86_OP_IMM
                values.append(i.operands[-1].imm % limit)
            else:
                assert text == spec, (hex(pc),text,spec)
            pc += i.size
        return pc, values

    pc, result = 31, []
    for n in range(9):
        sh = 0
        reg = "r15"
        if n >= 5:
            pc, (sh,) = block(pc,"mov rcx, r15;shr rcx, #")
            reg = "rcx"
        pc, (value,top,dst) = block(pc,f"mov eax, #;cmp {reg}, #;jb #")
        assert dst == end
        result.append((top << sh,value))
    pc, (a,value,dst) = block(pc,"movabs rcx, #;mov eax, #;cmp r15, rcx;"+
                              ("jbe #" if native else "jb #"))
    assert dst == end
    result.append((a+native,value))
    for n in range(4):
        reg = "rax" if n == 0 else "rdx"
        inclusive = native and n < 2
        branch = ("jbe" if inclusive else "jb") if native else "jae"
        pc, (top,dst) = block(pc,f"movabs {reg}, #;cmp r15, {reg};{branch} #")
        if not n:
            b = top
        fall, (value,) = block(dst if native else pc,"movabs rax, #")
        if not native or n < 3:
            _, (fall,) = block(fall,"jmp #")
        assert fall == (end-3 if native else end)
        result.append((top+inclusive,value+native))
        if not native:
            pc = dst
    pc, (last,) = block(pc,"movabs rdx, #;cmp r15, rdx;cmovb rax, rcx")
    if native:
        _, (pc,) = block(pc,"jmp #")
        pc, _ = block(pc,"inc rax")
    assert pc == end and used == set(code)
    result.extend([(last,a+native),(limit,b+native)])
    assert result == [(min(limit,10**(5+i)),10**i) for i in range(16)]
    return result


def powers(body,native):
    # Same low-bit products and min exit, including relative branches.
    start = 0x1ca if native else 0x1c5
    prefix = body[start:start+0x69]
    assert prefix == elf.read(0x5a01310+0x1ca,0x69)
    stop = 0x276 if native else 0x269
    code = list(md.disasm(body[start+0x69:stop],start+0x69))
    tail = [(i.mnemonic+" "+i.op_str).strip() for i in code]
    restore = ["mov rax, rdi","pop rbx","pop r14","pop r15","ret"]
    common = ["and esi, 0xfffffff0","cmp esi, 0x10"]
    wanted = ["je 0x19","mov rdi, rax"]
    if native:
        wanted += ["movabs rdx, 0x2386f26fc0ffff","inc rdx","mov rax, rcx","mul rdx",
                   "seto dl",*common,"jne 0x26d","mov rcx, rax","test dl, dl",
                   "mov rax, rdi","je 0x1d1","jmp 0x19",*restore]
    else:
        wanted += ["movabs rdx, 0x2386f26fc10000","mov rax, rcx","mul rdx","jo 0x260",
                   "mov rcx, rax",*common,"mov rax, rdi","je 0x1cc","jmp 0x19",*restore]
    assert tail == wanted and code[-1].address+1 == stop
    assert body[25:31] == elf.read(0x5a01310+25,6)
    caps, routes = [], Counter()
    for d in range(256):
        low = 10**(d & 15)
        product = low * (code[2].operands[1].imm + native)
        if d < 16:
            route = "low"
        elif not d & 16:
            route = "skip"
        elif native and d >= 32:
            route = "high"
        elif product >= limit:
            route = "overflow"
        elif d >= 32:
            route = "high"
        else:
            route = "product"
        routes[route] += 1
        cap = low if route == "low" else product if route == "product" else None
        assert cap == check.model.pow10_transcribed(d)[1]
        caps.append(cap)
    print("target" if native else "rust",dict(routes))
    return caps


def certify(body,native):
    intervals = ladder(body,native)
    caps = powers(body,native)
    return [[min(value,cap) if cap else value for cap in caps] for _,value in intervals]


def reject(body,native,positions):
    for pos in positions:
        changed = bytearray(body)
        changed[pos] ^= 1
        try:
            certify(bytes(changed),native)
        except (AssertionError,KeyError):
            continue
        raise AssertionError(hex(pos))
    print("rejected",list(map(hex,positions)))


print("RE-004 #3908 python3 -B",here/"prove.py","capstone",cs.__version__)
with tempfile.TemporaryDirectory(dir="work") as tmp:
    exe = check.compile_pair(Path(tmp),(check.here/"run.rs").read_text())
    check.check(exe)
    raw = elf.section(exe.with_suffix(".o").read_bytes(),".text.spot")
    matrix = certify(raw,False)
    print("exclusive end, scale",ladder(raw,False))
    reject(raw,False,[0xdf,0x102,0x16a,0x239,0x247,0x255])
    for va in (0x2892150,0x5a01310):
        target = elf.read(va,elf.ends[va]-va)
        assert certify(target,True) == matrix
        reject(target,True,[0xdf,0x102,0x13e,0x174,0x248,0x24f,0x258,0x263])
        print(json.dumps(dict(label="spot",component="assets",dependency=None,
            artifact_sha256=elf.sha(elf.target),va=hex(va),size=len(target),
            target_sha256=elf.sha(target),source_size=len(raw),source_sha256=elf.sha(raw),
            source_hex=raw.hex(),offset=0,result="extent-mismatch",cells=4096,
            matrix_sha256=elf.sha(json.dumps(matrix).encode()))))
    cases = [(0,1,0,d,0,1,p) for d in range(256)
             for lo,hi in zip([0]+[10**i for i in range(5,20)],
                              [10**i for i in range(5,20)]+[limit]) for p in (lo,hi-1)]
    check.exercise(exe,cases,check.oracle)

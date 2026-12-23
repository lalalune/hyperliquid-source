"""RE-012 #11358. Static #115 witnesses and qword provenance. MIT."""
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack, unpack_from
import json
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
META = "9d4e9dd2f8a832ed7cff5eeba815ee5db7665d467cc49957d32b615acbcfa87e"
# Half-open instruction intervals within decoded FDEs. Preserve cold exits as edges.
SPANS = {
    0x2adce40: [(0x2adce59,0x2adce64),(0x2add95b,0x2add968),(0x2add9e7,0x2adda1d),
                (0x2addb77,0x2addbaf),(0x2addc0b,0x2addc1a),(0x2adddb8,0x2adddf7),
                (0x2addf6b,0x2addf90),(0x2add8cc,0x2add8e6)],
    0x2af45f0: [(0x2af4604,0x2af460a),(0x2af4782,0x2af47dd),(0x2af487e,0x2af4886),
                (0x2af49a0,0x2af49c9),(0x2af4a16,0x2af4a24),(0x2af4a60,0x2af4a7a),
                (0x2af5206,0x2af520e),(0x2af523a,0x2af5278),(0x2af536c,0x2af5376),
                (0x2af5b09,0x2af5b0d),(0x2af5c23,0x2af5c2f)],
    0x2af0660: [(0x2af06bb,0x2af06e2),(0x2af071d,0x2af074c),(0x2af0783,0x2af07e0),
                (0x2af383c,0x2af3843)],
    0x595aff0: [(0x595affb,0x595b038),(0x595b05d,0x595b066),(0x595b0d4,0x595b112),
                (0x595b135,0x595b159)],
    0x50d9c50: [(0x50d9c61,0x50d9c73),(0x50d9f48,0x50d9f77),(0x50d9f90,0x50d9f98),(0x50d9fbf,0x50d9fc8)],
    0x57c3920: [(0x57c39a5,0x57c39d4)],
    0x2aeaef0: [(0x2aeaf57,0x2aeaf5c),(0x2aebd9d,0x2aebdeb),(0x2aebeaf,0x2aebec0),(0x2aebf07,0x2aebf10),
                (0x2aebf33,0x2aebf39),(0x2aebf76,0x2aebf7d),(0x2aec12c,0x2aec18c),
                (0x2aec356,0x2aec3f5),(0x2aec58a,0x2aec58f),(0x2aec69c,0x2aec6a3),
                (0x2aec749,0x2aec78d),(0x2aec844,0x2aec866),(0x2aec9de,0x2aec9fd),
                (0x2aeca19,0x2aeca65),(0x2aeca9e,0x2aecaad)],
    0x2c7c740: [(0x2c7c74e,0x2c7c7cd)],
}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def check(ok, detail):
    if not ok:
        raise ValueError(detail)


def project(code):
    """Follow only the listed qword/vector moves and four resolved copy sites."""
    mem = {("rbp", k): f"state+{k:x}" for k in range(16, 56, 8)}
    regs = {}
    pointers = {}
    copies = []
    for va, i in code.items():
        if not (0x2aec356 <= va < 0x2aec3b9 or 0x2aec749 <= va < 0x2aecaad):
            continue
        if i.mnemonic == "call":
            if va not in (0x2aec864,0x2aec9ee,0x2aeca2e,0x2aeca63):
                continue
            check(i.op_str == "rbp" or va == 0x2aeca2e, "copy call")
            for off in range(0, size, 8):
                dst, src = pointers["rdi"], pointers["rsi"]
                mem[dst[0], dst[1]+off] = mem.get((src[0], src[1]+off))
            copies.append(f"{va:x} {src[0]}+{src[1]:x} -> {dst[0]}+{dst[1]:x} {size:#x}")
        elif len(i.operands) == 2:
            d, s = i.operands
            def key(op):
                return i.reg_name(op.mem.base), op.mem.disp
            if i.mnemonic == "lea":
                pointers[i.reg_name(d.reg)] = key(s)
            elif i.mnemonic.startswith("mov"):
                if i.op_str.startswith("edx, "):
                    size = s.imm
                elif i.op_str in ("rdi, r15", "rsi, r15"):
                    pointers[i.reg_name(d.reg)] = pointers["r15"]
                elif d.size in (8,16):
                    for n in range(0,d.size,8):
                        def slot(op):
                            if op.type == cs.CS_OP_REG:
                                return regs, (i.reg_name(op.reg), n)
                            base, disp = key(op)
                            return mem, (base, disp+n)
                        target, field = slot(d)
                        if s.type == cs.CS_OP_IMM:
                            target[field] = s.imm
                        else:
                            origin, source = slot(s)
                            target[field] = origin.get(source)
    expect = {0x198:0,0x1a8:"state+10",0x1b0:"state+28",0x1b8:"state+18",
              0x1c0:"state+20",0x1d0:"state+30",0x9a0:"state+28",0x9a8:"state+30"}
    actual = {k:mem.get(("rbx",k)) for k in expect}
    check(actual == expect, f"poller carry {actual}")
    return copies + [f"poller+{k:x} <- {v}" for k,v in actual.items()]


def verify():
    target = ROOT / "artifacts/node/115/hl-node"
    meta = target.with_name("node_metadata.json").read_bytes()
    b = target.read_bytes()
    check(sha256(b).hexdigest() == SHA and sha256(meta).hexdigest() == META, "input")
    h = json.loads(meta)["hvs"]
    check((h["hyperliquid_index"], h["c"]["NodeMetadata"]["hv"]) == (115,109), "metadata")
    sec = sections(b)
    fdes = {f["start"]:f for f in eh_frame_records(b,sec)[1] if f["start"] in SPANS}
    table = {s["name"]:s for s in sec}
    def data(name):
        s = table[name]
        return memoryview(b)[s["offset"]:s["offset"]+s["size"]]
    text = table[".text"]
    bias = text["address"] - text["offset"]
    check(bias == 0x1000 and table[".rodata"]["address"] == table[".rodata"]["offset"],"VA")
    log = [f"node #115 {SHA}", f"metadata {META} index=115 hv=109"]
    code, digests = {}, {}
    for start, spans in SPANS.items():
        f = fdes[start]
        body = b[start-bias:f["end"]-bias]
        digest = digests[start] = sha256(body).hexdigest()
        log.append(f'FDE {f["fde"]:x} [{start:x},{f["end"]:x}) file {start-bias:x} sha256 {digest}')
        decoded = {a:n for a,n,_,_ in md.disasm_lite(body,start)}
        for lo, hi in spans:
            check(lo in decoded and hi in decoded and lo < hi, hex(lo))
            part = list(md.disasm(b[lo-bias:hi-bias],lo))
            check(sum(i.size for i in part) == hi-lo, "short decode")
            for i in part:
                code[i.address] = i
                log.append(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
    for component,starts in [("abci",[0x595aff0]),("node-runtime",[0x57c3920,0x2c7c740])]:
        rows = json.loads((ROOT/f"research/byte-windows/fp-{component}.json").read_bytes())["windows"]
        for a in starts:
            row, = [r for r in rows if r["start"] == a and r["target"] == "node115"]
            check((row["end"],row["target_body_sha256"]) == (fdes[a]["end"],digests[a]),"registry")
            log.append("registered " + row["id"])
    slots = {0x64e7468:0x595aff0,0x64e7440:0x5a6bfb0,0x64e7418:0x4ec71b0,
             0x64e73a0:0x3c13610,0x64b6818:0x9383c5}
    rel = [(p,t,v) for p,t,v in iter_unpack("<QQq",data(".rela.dyn")) if p in slots or p==0x64df508]
    check(sorted(rel) == sorted([(k,8,v) for k,v in slots.items()]+[(0x64df508,7<<32|6,0)]),"relocation")
    name = unpack_from("<I",data(".dynsym"),7*24)[0]
    check(bytes(data(".dynstr")[name:name+7]) == b"memcpy\0","copy import")
    for p,t,v in rel:
        log.append(f"RELA {p:x} {t:x} {v:x}" + (" memcpy" if t!=8 else ""))
    for va,slot in [(0x2af07ba,0x64e7468),(0x2aec3ef,0x64e7440),(0x2aec69c,0x64df508),
                    (0x2aeca2e,0x64df508),(0x2af079c,0x64df508),(0x2af07da,0x64df508),
                    (0x2add95b,0x64e73a0),(0x2aebdc7,0x64e7418),(0x595b000,0x64b6818)]:
        i = code[va]
        check(va+i.size+i.operands[-1].mem.disp == slot,hex(va))
    for a,n in [(0x458f28,8),(0x458d80,8),(0x9383c5,13),(0x60f574,62),(0x459180,8),(0x43bcbc,38)]:
        log.append(f"data {a:x} {b[a:a+n].hex()} {b[a:a+n]!r}")
    for site, dest in [(0x2aec151,0x2af0660),(0x2af072f,0x2af45f0),(0x2af4797,0x2adce40),
                       (0x595b0e7,0x50d9c50),(0x50d9f55,0x57c3920)]:
        i = code[site]
        check(i.mnemonic == "call" and i.operands[0].imm == dest,hex(site))
    check([unpack_from("<d",b,a)[0] for a in (0x458f28,0x458d80)] == [540,840],"age limits")
    log += project(code)
    # Change actual operands independently of the image digest and transcript checks.
    for va in (0x2aec373,0x2aec377,0x2aec37b,0x2aec38f,0x2aec3ab,0x2aec774,0x2aeca4f,0x2aecaa6):
        i = code[va]
        raw = bytearray(i.bytes)
        raw[i.imm_offset if va==0x2aec38f else i.disp_offset] ^= 1 if va==0x2aec38f else 8
        alt, = md.disasm(bytes(raw),va)
        try:
            project({**code, va:alt})
        except ValueError as e:
            check(str(e).startswith("poller carry"),str(e))
            log.append(f"rejected {va:x} {raw.hex()} {alt.mnemonic} {alt.op_str}")
        else:
            raise ValueError(f"surviving mutation {va:x}")
    out = ("\n".join(log)+"\n").encode()
    if sys.argv[1:] == ["--record"]:
        (HERE/"records.txt").write_bytes(out)
    check(out == (HERE/"records.txt").read_bytes(),"raw record mismatch")
    print(f"Capstone {cs.__version__} FDEs={len(fdes)} instructions={len(code)} registered=3 relocations={len(rel)}")
    print("poller_fields=8/8 rejected_operand_mutations=8/8 records_sha256="+sha256(out).hexdigest())


if __name__ == "__main__":
    verify()

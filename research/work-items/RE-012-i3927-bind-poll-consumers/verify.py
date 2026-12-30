"""Static comparison of two complete #115 listen poll FDEs and two unlinked Rust objects."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
import json
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc

A, B = 0x2a64130, 0x2b905a0


def _strict_object_pairs_219_0004(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def require(ok, what):
    if not ok:
        raise ValueError(what)


def decode(blob):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    code = list(md.disasm(blob, 0))
    require(sum(i.size for i in code) == len(blob), "incomplete decode")
    return code


def boundaries(code):
    return {i.address: k for k, i in enumerate(code)} | {code[-1].address + code[-1].size: len(code)}


def sites(code, rows):
    ix = boundaries(code)
    return [(ix[p], ix[p+n], ix[lp] if lp else None, action) for p, n, lp, action in rows]


def check_state(code):
    at = {i.address: (i.mnemonic, i.op_str) for i in code}
    require(at[10] == ("sub", "rsp, 0xf8"), "frame")
    for offset, base, slot in [(0x1c, "rsi", 0x195), (0x38, "rbx", 0x194), (0xbe, "rbx", 0x188),
                               (0x185, "rbx", 0xca), (0x2bb, "rbx", 0x158), (0x2ea, "rbx", 0x150)]:
        require(at[offset] == ("movzx", f"eax, byte ptr [{base} + {slot:#x}]"), "resume or port field")
    require(at[0x3f] == ("mov", "dword ptr [rbx + 0x190], 0"), "wildcard")
    require(at[0x8d] == ("mov", "qword ptr [rbx + 0x38], 0xb"), "descriptor")


def check_fields(code, refs):
    """Check each field against the operand encoding of its instruction."""
    by_end = {i.address + i.size: i for i in code}
    special = {0x66: 20, 0xc8: 12, 0x193: 28, 0x2cc: 48, 0x2f4: 64, 0x353: 20}
    require(len(refs) == len({p for p, _, _ in refs}) == 88, "relocations")
    for pos, kind, add in refs:
        ins = by_end.get(pos+4)
        require(ins is not None and ins.size >= 5 and ins.bytes[-4:] == bytes(4), "field")
        if ins.bytes[0] == 0xe8:
            expected = 4
        else:
            require(ins.disp_size == 4 and ins.disp_offset == ins.size-4 and
                    any(op.type == capstone.CS_OP_MEM and ins.reg_name(op.mem.base) == "rip"
                        for op in ins.operands), "RIP operand")
            require(ins.mnemonic in ("call", "mov", "lea"), "field instruction")
            expected = 2 if ins.mnemonic == "lea" or pos == 0x66 else 9
        require((kind, add) == (expected, special.get(pos, -4)), "relocation kind or addend")


def consumers(wild, pair):
    """Compare compiler metadata, leaving both compiler objects intact."""
    a, first = wild
    b, second = pair
    cut = boundaries(a)[0x99b]
    move = a[cut]
    require((move.mnemonic, move.op_str, move.size) == ("mov", "rax, rcx", 3), "return move")
    require([i.mnemonic for i in a[:cut]+a[cut+1:]] == [i.mnemonic for i in b], "consumer sequence")
    check_fields(a, first["refs"])
    check_fields(b, second["refs"])

    def shift(pos):
        require(not move.address < pos < move.address+move.size, "inside move")
        return pos if pos <= move.address else pos-move.size

    require([[shift(p), k, add] for p, k, add in first["refs"]] == second["refs"], "consumer fields")
    require([(shift(p), shift(p+n), shift(lp), act) for p, n, lp, act in first["sites"]]
            == [(p, p+n, lp, act) for p, n, lp, act in second["sites"]], "consumer sites")


def compare(native, native_sites, obj, metadata):
    left, right = decode(native), decode(obj)
    for code in (left, right):
        check_state(code)
    a, b = boundaries(left), boundaries(right)
    require(len(left) == len(right) == 542, "instruction count")
    require(sites(left, native_sites) == sites(right, metadata["sites"]), "landing pads")
    check_fields(right, metadata["refs"])
    fields = {p: (k, add) for p, k, add in metadata["refs"]}
    require(len(fields) == len(metadata["refs"]) == 88, "relocations")
    counts, residual = Counter(), []
    for x, y in zip(left, right, strict=True):
        require(x.mnemonic == y.mnemonic, "mnemonic")
        if x.mnemonic.startswith("j") and x.operands[0].type == capstone.CS_OP_IMM:
            require(y.operands[0].type == capstone.CS_OP_IMM and a[x.operands[0].imm] == b[y.operands[0].imm],
                    "branch ordinal")
            counts["direct_branch"] += 1
        elif y.address+y.size-4 in fields:
            pos = y.address+y.size-4
            kind, add = fields.pop(pos)
            require(kind in (2, 4, 9) and y.bytes[-4:] == bytes(4), "field")
            require(x.bytes[:-4] == y.bytes[:-4], "field opcode")
            counts["relocation"] += 1
        elif x.bytes == y.bytes:
            counts["identical"] += 1
        else:
            residual.append([x.address, x.op_str, y.address, y.op_str])
    require(not fields and counts == {"identical": 357, "direct_branch": 79, "relocation": 88}, "partition")
    require(len(residual) == 18, "residual count")
    return dict(partition=dict(counts), residual=residual)


def report():
    image = uc.load_target()
    summary = {}
    for start, length in ((A, 2727), (B, 2722)):
        require(image.fdes[start]["end"] == start+length, "FDE")
        body = image.body(start, length)
        code = decode(body)
        check_state(code)
        summary[hex(start)] = [length, len(code), sum(i.mnemonic == "call" for i in code),
                               len(image.frame(start)["sites"]), sha256(body).hexdigest()]
    models = []
    for name in ("linuxwild", "linuxpair"):
        raw = (HERE / (name+".bin")).read_bytes()
        meta = json.loads((HERE / (name+".json")).read_bytes())
        code = decode(raw)
        check_state(code)
        models.append((code, meta))
        summary[name] = [len(raw), len(code), sum(i.mnemonic == "call" for i in code),
                         len(meta["sites"]), sha256(raw).hexdigest()]
    consumers(*models)
    return dict(target=uc.SHA256, summary=summary, poll_b=compare(body, image.frame(B)["sites"], raw, meta))


if __name__ == "__main__":
    require(report() == json.loads((HERE / "records.json").read_bytes(), object_pairs_hook=_strict_object_pairs_219_0004), "report")
    print("B: 542 mnemonics, 79 direct branch destinations and 31 LSDA sites agree by ordinal; 18 residual instructions")

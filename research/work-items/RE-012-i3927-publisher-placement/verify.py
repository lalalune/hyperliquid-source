"""Recover the node #115 publisher operands from other functions and dynamic imports."""
import argparse
import importlib.util
import json
from pathlib import Path
import re
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as u
from unwind_compare_115 import require

spec = importlib.util.spec_from_file_location(
    "peers", HERE.parent / "RE-012-i3927-node-runtime-1226-peers/verify.py")
peers = importlib.util.module_from_spec(spec)
spec.loader.exec_module(peers)
START, SIZE = 0x4dfe550, 374
# Startup poll, constructor call, initialized check, observer sibling, sibling call.
PATHS = ((0x2af0660, 0xb2b, 0x3e20, 0x2af45f0, 0x1132),
         (0x2cbbbe0, 0xc80, 0x3f23, 0x2cc1120, 0x131e))


def inputs(rebuild=False):
    rec, models = peers.load()
    obj = models[0]
    obj["rel"] = [{k: v for k, v in r.items() if k not in ("target", "slot")}
                  for r in obj["rel"]]
    require(peers.sha(obj["body"]) == "b94e047aa78ebb6d06adcb0b5b22280a8c7e966ac346ff6e3af4899d0a896be7",
            "unexpected compiler input")
    if rebuild:
        (ROOT / "work").mkdir(exist_ok=True)
        first, second = (peers.build(("publisher", n)) for n in range(2))
        require(first == second, "two clean builds differ")
        fresh, = [f for name, group in first.items() if rec["models"][0]["symbol"] in name
                  for f in group if len(f["body"]) == SIZE]
        require(obj == fresh, "publisher build differs")
        return fresh
    return obj


def decode(raw, base):
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    ins = {op.address-base: op for op in cs.disasm(raw, base)}
    require(sum(op.size for op in ins.values()) == len(raw), f"incomplete decode at {base:#x}")
    return ins


def witness(image, base, evidence):
    size = image.fdes[base]["end"] - base
    require(base+size <= START or base >= START+SIZE, "overlapping witness")
    raw = image.body(base, size)
    evidence[hex(base)] = dict(size=size, sha256=peers.sha(raw))
    return decode(raw, base)


def sequence(ops, off, *patterns):
    for wanted in patterns:
        op = ops[off]
        actual = (op.mnemonic + " " + op.op_str).replace(" ptr ", " ").replace(" + ", "+")
        require(actual == wanted, f"{op.address:#x} {actual} != {wanted}")
        off += op.size
    return off


def rip(op, mnemonic):
    mem = op.operands[-1]
    require(op.mnemonic == mnemonic and mem.type == capstone.x86.X86_OP_MEM
            and mem.mem.base == capstone.x86.X86_REG_RIP, f"RIP operand at {op.address:#x}")
    return op.address + op.size + op.disp


def direct(op):
    require(op.mnemonic == "call" and op.operands[0].type == capstone.x86.X86_OP_IMM,
            f"direct call at {op.address:#x}")
    return op.operands[0].imm


def imported(image, section, kind, name):
    syms = list(image._symtab(".dynsym", ".dynstr"))
    sec = image.secs[section]
    raw = image.data[sec["offset"]:sec["offset"]+sec["size"]]
    slot, = [at for at, info, add in struct.iter_unpack("<QQq", raw)
             if info & 0xffffffff == kind and add == 0 and syms[info >> 32][0] == name]
    return slot


def owner(image, poll, call, flag, evidence):
    p = witness(image, poll, evidence)
    sequence(p, call-33, "lea rdi, [rbx+0x208]")
    sequence(p, call-4, "push r11", "push r10")
    require(image.slots[rip(p[call], "call")] == hex(START), "wrong constructor")
    sequence(p, call+6, "add rsp, 0x10", "mov byte [rbx+0x55e], 1")
    sequence(p, flag, "cmp byte [rbx+0x55e], 0", f"je {poll+flag+28:#x}",
             "lea rdi, [rbx+0x208]")
    drop = direct(p[flag+16])
    ops = witness(image, drop, evidence)
    sequence(ops, 4, "mov rbx, rdi", "add rdi, 0x2a0")
    sequence(ops, 0x35, "cmp byte [rbx+0x260], 0", f"jne {drop+0x7c:#x}")
    arcs = {}
    for off, member, skip in ((0x1b, 0x2c8, 0x35), (0x3e, 0x290, 0x58), (0x58, 0x298, 0x7c)):
        pos = sequence(ops, off, f"mov rax, qword [rbx+{member:#x}]", "lock dec qword [rax]",
                       f"jne {drop+skip:#x}")
        if member == 0x298:
            pos = sequence(ops, pos, "add rbx, 0x298", "mov rdi, rbx", "add rsp, 8",
                           "pop rbx", "pop r14")
            arcs[member] = rip(ops[pos], "jmp")
        else:
            pos = sequence(ops, pos, f"lea rdi, [rbx+{member:#x}]")
            arcs[member] = rip(ops[pos], "call")
    panic = rip(ops[0xf2], "call")
    require(len(set(arcs.values())) == 3 and rip(ops[0x9e], "call") == arcs[0x298]
            and rip(ops[0xd5], "call") == arcs[0x2c8] and rip(ops[0xa6], "call") == panic,
            "inconsistent unwind slots")
    resume = direct(ops[0xed])
    at = image._offset(".plt", resume)
    stub = decode(image.data[at:at+6], resume)
    require(rip(stub[0], "jmp") == imported(image, ".rela.plt", 7, "_Unwind_Resume"),
            "wrong resume import")
    return arcs, panic, resume, direct(ops[0xe])


def sibling(image, base, call, evidence):
    ops = witness(image, base, evidence)
    label = rip(ops[call-30], "lea")
    scale_load = ops[call-15]
    scale = rip(scale_load, scale_load.mnemonic)
    require(ops[call-30].op_str.startswith("rdx, ") and scale_load.mnemonic in ("movsd", "movq")
            and scale_load.op_str.startswith("xmm0, "), "observer arguments")
    sequence(ops, call-7, "mov ecx, 0x10", "xor esi, esi")
    observer = rip(ops[call], "call")
    site, = [s for s in image.frame(base)["sites"] if s[0] <= call < s[0]+s[1]]
    require(site[2] != 0 and site[3] == 0, "missing cleanup")
    pad = site[2]
    # The last store of the 40-byte sender copy and the landing pad agree on its address.
    store = ops[call-38]
    scratch = store.operands[0].mem.disp
    sequence(ops, call-38, f"movaps xmmword [rsp+{scratch:#x}], xmm0")
    sequence(ops, pad+ops[pad].size, f"lea rdi, [rsp+{scratch:#x}]")
    cleanup = pad+ops[pad].size+8
    sender = direct(ops[cleanup])
    require(sender in image.fdes and ops[cleanup+5].mnemonic == "lock dec", "sender unwind")
    branch = cleanup+5+ops[cleanup+5].size
    argument = branch+ops[branch].size
    require(ops[branch].mnemonic == "jne" and ops[argument].mnemonic == "lea"
            and ops[argument].op_str.startswith("rdi, [rsp + "), "execution Arc branch")
    execution = rip(ops[argument+ops[argument].size], "call")
    evidence[hex(base)].update(site=list(site), sender_stack=hex(scratch), sender_call=hex(cleanup))
    return label, scale, observer, sender, execution


def compiler_layout(obj):
    ops = decode(obj["body"], 0)
    sequence(ops, 0x14, "mov r12, r8", "mov r13, rcx", "mov rbp, rdx", "mov rbx, rsi",
             "mov r14, rdi", "mov rax, qword [rsp+0x2b8]", "mov qword [rsp], rax",
             "mov rax, qword [rsp+0x2b0]", "mov qword [rsp+0x10], rax", "mov qword [rsp+8], r8")
    sequence(ops, 0x97, "mov edx, 0x260", "mov rdi, r14")
    sequence(ops, 0xa5, "mov qword [r14+0x2c8], r12", "mov byte [r14+0x260], 0")
    sequence(ops, 0xe7, "mov rax, qword [rsp+0x10]", "mov qword [r14+0x290], rax",
             "mov rax, qword [rsp]", "mov qword [r14+0x298], rax")
    for pos, source, addr, call in ((0x116, "rsp", "rsp+0x2b8", 0x128),
                                   (0x12e, "rsp+0x2b0", "rsp+0x2b0", 0x144),
                                   (0x14a, "rsp+8", "rsp+8", 0x15a)):
        end = sequence(ops, pos, f"mov rax, qword [{source}]", "lock dec qword [rax]",
                       f"jne {call+6:#x}", f"lea rdi, [{addr}]")
        require(end == call, "Arc argument")
    sequence(ops, 0x160, "mov rdi, rbx")
    layout = [(68, 2, ".Lanon"), (81, 2, ".LCPI"), (94, 9, "Observer3new"), (161, 9, "memcpy"),
              (298, 9, "drop_slow"), (326, 9, "drop_slow"), (348, 9, "drop_slow"),
              (356, 4, "Counted"), (364, 4, "_Unwind_Resume"), (370, 9, "panic_in_cleanup")]
    for (pos, kind, symbol), r in zip(layout, obj["rel"], strict=True):
        require((pos, kind) == (r["offset"], r["kind"]) and symbol in r["symbol"], "relocation")
        if kind != 2:
            op = ops[pos-(2 if kind == 9 else 1)]
            require(op.mnemonic == "call" and op.address+op.size == pos+4, "call boundary")


def resolve(image, obj):
    compiler_layout(obj)
    evidence, paths, alternatives = {}, [], []
    memcpy = imported(image, ".rela.dyn", 6, "memcpy")
    for poll, call, flag, base, obs in PATHS:
        arcs, panic, resume, normal = owner(image, poll, call, flag, evidence)
        label, scale, observer, sender, execution = sibling(image, base, obs, evidence)
        require(execution == arcs[0x2c8] and normal != sender, "owner / sibling disagreement")
        paths.append([label, scale, observer, memcpy, arcs[0x298], arcs[0x290], arcs[0x2c8],
                      sender, resume, panic])
        alternatives.append(hex(normal))
    require(paths[0] == paths[1], "independent paths disagree")
    ro = image.secs[".rodata"]
    data = image.data[ro["offset"]:ro["offset"]+ro["size"]]
    aliases = {}
    for r, literal, dest in zip(obj["rel"][:2], (b"execution_sender", struct.pack("<d", 0.01)),
                                paths[0][:2], strict=True):
        candidates = [ro["address"]+m.start() for m in re.finditer(re.escape(literal), data)]
        require(literal.hex() == r["data"] and dest in candidates, "compiler literal")
        aliases[str(r["offset"])] = list(map(hex, candidates))
    return paths[0], dict(witnesses=evidence, constants=aliases, initialized_sender_calls=alternatives)


def place(obj, destinations):
    out = bytearray(obj["body"])
    end = 0
    for r, dest in zip(obj["rel"], destinations, strict=True):
        pos = r["offset"]
        require(end <= pos and out[pos:pos+4] == bytes(4) and r["addend"] == -4, "placeholder")
        struct.pack_into("<i", out, pos, dest+r["addend"]-START-pos)
        end = pos+4
    return bytes(out)


def calculate(image, obj):
    destinations, report = resolve(image, obj)
    body = place(obj, destinations)
    frame = image.frame(START)
    require(frame["range"] == SIZE == len(body), "publisher FDE")
    cfi = frame["cfa"]
    require(cfi[:5] == b"\x04\0\0\0\0" and cfi[5:].rstrip(b"\0") == obj["cfi"]
            and image.cies[frame["cie_va"]]["augmentation"] == obj["augmentation"], "publisher CFI")
    at = image._offset(".gcc_except_table", frame["lsda_va"])
    require(image.data[at:at+len(obj["lsda"])] == obj["lsda"]
            and (65, 33, 0x113, 0) in frame["sites"], "publisher LSDA")
    target = image.body(START, SIZE)
    fields = []
    for r, dest in zip(obj["rel"], destinations, strict=True):
        pos = r["offset"]
        field = dict(r, destination=hex(dest), linked=body[pos:pos+4].hex(),
                     observed=target[pos:pos+4].hex())
        if r["kind"] == 9:
            field["callee"] = "memcpy" if r["symbol"] == "memcpy" else image.slots[dest]
        fields.append(field)
    def differences(raw):
        return [i for i, (a, b) in enumerate(zip(raw, target, strict=True)) if a != b]
    report.update(node115=u.SHA256, start=hex(START), end=hex(START+SIZE), masks=[],
                  before=differences(obj["body"]), after=differences(body), fields=fields,
                  object_sha256=peers.sha(obj["body"]), linked_sha256=peers.sha(body),
                  target_sha256=peers.sha(target), cfi=obj["cfi"].hex(), lsda=obj["lsda"].hex())
    require(not report["after"], f"publisher differences {report['after']}")
    return body, report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    body, report = calculate(u.load_target(), inputs(args.rebuild or args.write))
    for name, raw in (("linked.bin", body), ("comparison.json", (json.dumps(report, indent=2, sort_keys=True)+"\n").encode())):
        if args.write:
            (HERE / name).write_bytes(raw)
        require((HERE / name).read_bytes() == raw, name)
    print("RE-012 #3927 Linux x86-64 node #115", u.SHA256)
    print("Capstone", capstone.__version__, "two clean builds" if args.rebuild or args.write else "stored object")
    print(f"{START:#x}..{START+SIZE:#x} raw {SIZE-len(report['before'])}/{SIZE} -> {SIZE}/{SIZE}, no masks")
    for r in report["fields"]:
        print(r["offset"], r["destination"], r.get("callee", "-"), r["linked"], r["observed"])
    print("FDE, unwind program and exception table agree. SHA-256", peers.sha(body))


if __name__ == "__main__":
    main()

"""Rebuild seven Wave 3 hashbrown callers across shared helper variants."""
import argparse
import json
from pathlib import Path
import runpy
import struct

import capstone

PACKET = Path(__file__).resolve().parent
CTX = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-revm-context-link/rebuild.py"))
Q, J, A, R, B, S, T, F, digest, fields, read, require = (
    CTX[k] for k in ("Q", "J", "A", "R", "B", "S", "T", "F", "digest", "fields", "read", "require")
)
LENGTHS = {1664, 381, 374, 580, 490, 505, 751}


def external(p, v, j):
    require(v in p.frames and v not in p.rows and 0 <= j <= p.frames[v]-v-4, "outside field")
    return v+j+4+struct.unpack("<i", read(p.text, v+j, 4))[0]


def switch(p, obj, t, s, v):
    x, y = p.resolve(obj, s)
    section = x.get_section(y["st_shndx"])
    require(x is obj and section.name == ".rodata."+t.name and section.data() == bytes(16), "four-way switch")
    targets = []
    for j, k, a, sym in fields(x, y):
        require(k == 2 and j == len(targets)*4 and sym["st_shndx"] == t["st_shndx"] and
                not sym["st_value"] and 0 <= a-j < t["st_size"], "local branch")
        targets.append(v+a-j)
    require(len(targets) == 4, "all local targets")
    hits = []
    for i, (delta,) in enumerate(struct.iter_unpack("<i", p.ro[:len(p.ro)//4*4])):
        addr = p.base+4*i
        if addr+delta == targets[0]:
            data = b"".join(struct.pack("<i", dst-addr) for dst in targets)
            if data == p.ro[i*4:i*4+16]:
                hits.append(addr)
    hit, = hits
    return hit, targets


def rpc(p, compiled, facts):
    obj, t, code, refs = next(c for c in compiled.values() if len(c[2]) == 381)
    names = {s.name for j, k, a, s in refs if "drop_slow" in s.name}
    require(len(names) == 4, "four distinct Arc symbols")
    witnesses = []
    for label, (x, y) in sorted(p.symbols.items()):
        if ".jsonrpsee_core-" not in x.filename or y["st_info"]["type"] != "STT_FUNC" or label == t.name:
            continue
        calls = [(j, s.name) for j, k, a, s in fields(x, y) if k == 9 and a == -4 and s.name in names]
        if not calls:
            continue
        require(len(calls) == 4 and {name for j, name in calls} == names, "all four outside uses")
        for v in p.function(x, y)[2]:
            slots = {name: external(p, v, j) for j, name in calls}
            require(len(set(slots.values())) == 4 and len({p.got[q] for q in slots.values()}) == 1,
                    "four slots share one function")
            witnesses.append(dict(caller=v, label=label, slots=slots))
    require(len(witnesses) == 3 and all(w["slots"] == witnesses[0]["slots"] for w in witnesses), "RPC witnesses")
    facts["rpc"] = witnesses
    return witnesses[0]["slots"]


def unmatched(p, obj, sym, size):
    x, y = p.resolve(obj, sym)
    sec = x.get_section(y["st_shndx"])
    raw = sec.data()
    require(len(raw) == size and not J["compatible"](p, raw, [(j, k, a, 4) for j, k, a, s in fields(x, y)]),
            "negative compiler variant")
    return dict(name=sec.name, size=size, sha256=digest(raw))


def shared_arc(p, compiled, facts):
    obj, t, code, refs = next(c for c in compiled.values() if len(c[2]) == 490)
    drop, = [s for j, k, a, s in refs if k == 4 and s.name not in p.imports and
             "option..Option" in p.function(obj, s)[1].name]
    x, y, hits = p.function(obj, drop)
    v, = [v for v, r in p.rows.items() if r["end"]-v == 490]
    chosen = min(hits, key=lambda dst: abs(dst-v))
    j, name = next((j, s.name) for j, k, a, s in fields(x, y) if k == 9 and a == -4 and "drop_slow" in s.name)
    slots = sorted({external(p, q, j) for q in hits})
    selected = external(p, chosen, j)
    dst = p.got[selected]
    require(y["st_size"] == 95 and len(hits) == 9 and dst in p.frames and dst not in p.rows and
            p.slot_for(dst) == selected, "shared Arc slot from outside cleanup")
    facts["arc"] = dict(name=name, cleanup=chosen, offset=j, slot=selected, options=slots,
                        destination=dst, length=p.frames[dst]-dst)
    return name, selected, slots


def trampoline(p, obj, t, refs, v, sym, facts):
    chosen = {}
    for j, k, a, s in refs:
        if k != 4 or s.name in p.imports:
            continue
        x, y = p.resolve(obj, s)
        i = y["st_shndx"]
        if x is obj and i in (3, 5, 6):
            hits = p.function(x, y)[2]
            chosen[i] = min(hits, key=lambda dst: abs(dst-v))
    x, y = p.resolve(obj, sym)
    require(x is obj and y["st_shndx"] == 4 and t["st_shndx"] == 11 and
            sorted(chosen) == [3, 5, 6], "same-object anchor order")
    dst = (p.frames[chosen[3]]+15) & ~15
    require(dst in p.frames and p.frames[dst]-dst == 22 and (p.frames[dst]+15) & ~15 == chosen[5] and
            (p.frames[chosen[5]]+15) & ~15 == chosen[6], "single callback between consecutive helpers")
    data = read(p.text, dst, p.frames[dst]-dst)
    ins = [(i.mnemonic, i.op_str) for i in p.md.disasm(data, dst)]
    require([op for op, args in ins] == ["mov"]*4+["add", "jmp"] and
            ins[-2:] == [("add", "rdi, 0x40"), ("jmp", "rax")], "tail call with inline payload")
    facts["trampoline"] = dict(anchors=chosen, instructions=ins, rejected=unmatched(p, obj, sym, 25))
    return dst


def reserves(p, reg, v, code, choices):
    # Key-only and key-value precompile entries use 20 and 80 bytes respectively.
    large = any(i.mnemonic == "shl" and i.op_str.endswith(", 4") for i in p.md.disasm(code, 0))
    stride = 80 if large else 20
    near = sorted((q for q, r in reg.items() if "reserve_rehash" in r["label"] and
                   "closure" not in r["label"] and q not in p.rows), key=lambda q: abs(q-v))[:2]
    evidence = []
    for q in near:
        n = p.frames[q]-q
        raw = read(p.text, q, n)
        require(reg[q]["end"] == p.frames[q] and digest(raw) == reg[q]["target_body_sha256"], "reserve identity")
        ins = list(p.md.disasm(raw, q))
        widths = [w for w in (20, 80) if any(i.mnemonic == "add" and i.op_str == f"rdi, -{w:#x}" for i in ins)]
        width, = widths
        nested, = [int(i.op_str, 16) for i in ins if i.mnemonic == "call" and
                   i.op_str.startswith("0x") and int(i.op_str, 16) in choices]
        evidence.append(dict(va=q, width=width, array=nested, slot=p.slot_for(q)))
    dst, = [w for w in evidence if w["width"] == stride]
    require(len({w["array"] for w in evidence}) == 1, "reserves agree on array hash")
    return dict(selected=dst, options=evidence)

def compare(args):
    p = S["Placement"](args.deps)
    reg, compiled, facts = CTX["prepare"](p, args, LENGTHS)
    require(len(p.rows) == len(compiled) == 7, "remaining reserved cohort")
    p.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    facts["panic"] = A["panic"](p, compiled)
    rpc_slots = rpc(p, compiled, facts)
    arc_name, arc_slot, arc_slots = shared_arc(p, compiled, facts)
    facts.update(shuffle={}, precompile={})
    alternatives, predicted = set(), {}
    for v, row in sorted(p.rows.items()):
        obj, t, code, refs = compiled[row["source"]["body_sha256"]]
        links = []
        for ref in refs:
            j, k, a, s = ref
            choices = []
            if s.name in p.imports or "panicking" in s.name or "handle_alloc_error" in s.name:
                f = R["static_link"](p, obj, ref, {})
            elif s.name == facts["seed"]["static"]:
                f = F["field"](ref, "seed", facts["seed"]["slot"], facts["seed"]["storage"])
            elif s.name in rpc_slots:
                hits = p.function(obj, s)[2]
                dst = rpc_slots[s.name]
                choices = sorted(q for q, addr in p.got.items() if addr in hits)
                require(dst in choices, "compatible RPC slot")
                f = F["field"](ref, "RPC slot", dst, sorted(hits))
                f["basis"] = "outside"
            elif s.name == arc_name:
                facts["arc"]["rejected"] = unmatched(p, obj, s, 256)
                choices = arc_slots
                f = F["field"](ref, "Arc slot", arc_slot, facts["arc"]["destination"])
                f["basis"] = "outside"
            elif k == 9:
                require("reserve_rehash" in s.name, "reserve reference")
                if len(code) == 580:
                    dst, = p.function(obj, s)[2]
                    f = F["field"](ref, "reserve", p.slot_for(dst), dst)
                else:
                    proof = facts["precompile"][v]
                    proof["rejected"] = unmatched(p, obj, s, {505: 1296, 751: 1513}[len(code)])
                    choices = [q["slot"] for q in proof["options"]]
                    f = F["field"](ref, "reserve", proof["selected"]["slot"], proof["selected"]["va"])
                    f["basis"] = "stride"
            elif a == -5:
                addr, proof = B["shuffle"](p, obj, ref, code)
                f = F["field"](ref, "shuffle", addr, proof["value"])
                choices = proof["options"]
                facts["shuffle"][v] = proof
            else:
                x, y = p.resolve(obj, s)
                sec = x.get_section(y["st_shndx"])
                if "FnOnce" in sec.name:
                    addr = trampoline(p, obj, t, refs, v, s, facts)
                    f = F["field"](ref, "callback", addr, 22)
                    f["basis"] = "section order"
                elif sec.name.startswith(".text."):
                    _, fn, choices = p.function(obj, s)
                    n = len(sec.data())
                    basis = "direct" if len(choices) == 1 else "nearest"
                    if len(code) in (505, 751):
                        proof = facts["precompile"][v] = reserves(p, reg, v, code, choices)
                        addr = proof["selected"]["array"]
                        basis = "outside"
                    elif len(code) == 580:
                        src, = [r for _, _, _, r in refs if "reserve_rehash" in r.name]
                        u, fn, hits = p.function(obj, src)
                        reserve, = hits
                        offset, = [i for i, kind, b, name in fields(u, fn)
                                   if kind == 4 and b == -4 and name.name == s.name]
                        addr = external(p, reserve, offset)
                        facts["database"] = dict(reserve=reserve, array=addr, offset=offset)
                        basis = "outside"
                    else:
                        addr = min(choices, key=lambda q: abs(q-v))
                    require(addr in choices, "compatible helper")
                    f = F["field"](ref, "helper", addr, dict(length=n, options=sorted(choices)))
                    f["basis"] = basis
                elif sec.name.startswith(".data.rel.ro"):
                    f = F["field"](ref, "location", facts["panic"]["descriptor"], facts["panic"]["path"])
                elif sec.name == ".rodata."+t.name:
                    addr, targets = switch(p, obj, t, s, v)
                    f = F["field"](ref, "switch", addr, targets)
                else:
                    data, choices = p.literal(x, y)
                    if data == R["OVERFLOW"]:
                        f = F["field"](ref, "message", facts["panic"]["literal"], data.decode())
                    else:
                        require(data == bytes([128])*16, "control vector")
                        addr, = choices
                        f = F["field"](ref, "literal", addr, data.hex())
            alternatives.update((v, j, dst) for dst in choices if dst != f["destination"])
            links.append(f)
        predicted[v] = links, []
    return Q["finish"](p, compiled, predicted, facts, alternatives)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry", type=Path)
    parser.add_argument("deps", type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in compare(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift " + name)
        print(f"{digest(data)}  {name}")

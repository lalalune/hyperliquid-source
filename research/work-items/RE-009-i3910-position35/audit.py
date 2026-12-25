"""Verify disjoint placement, reference classes, corruption controls and downstream uses."""
from collections import Counter
from copy import deepcopy
import json
from pathlib import Path
import struct
import sys

import capstone as cs

from bracket import (B, BASE, DB, Image, NODE, NONE, RESULT, ROOT, WRITE, blind, call_to,
                     complement, digest, exterior, instructions, order, path_view, placement,
                     project, rela, require, rip)


def clean_source(link):
    # Leave only the path, field offset and order of the compiled descriptors.
    trimmed = {"callers": {}}
    for name, caller in link["callers"].items():
        fields = [dict(location=[f["location"][0]], offset=f["offset"], address=f["address"])
                  for f in caller["fields"]]
        trimmed["callers"][name] = dict(size=caller["size"], fields=fields)
    return trimmed


def exposure_control(img, view, paths):
    scratch = bytearray(img.data)
    for a, n in blind.EXCLUDE.items():
        p = img._offset(".text", a)
        scratch[p:p+n] = b"\x90" * n
    for name in (".data.rel.ro", ".data", ".rodata", ".got", ".got.plt"):
        s = img.secs[name]
        begin = s["offset"]
        scratch[begin:begin+s["size"]] = b"\x55" * s["size"]
    r = img.secs[".rela.dyn"]
    count = 0
    for i, (slot, kind, ptr) in enumerate(rela(img)):
        if kind != 8 or ptr not in img.fdes:
            p = r["offset"] + i*24
            scratch[p:p+24] = bytes(24)
            count += 1
    erased = Image(bytes(scratch))
    require(not set(paths).intersection(erased.slots), "path slots leaked")
    require(project(erased) == view, "code projection changes on withheld data")
    return count


def reject(fn):
    try:
        fn()
    except (KeyError, ValueError):
        return
    raise ValueError("counterexample accepted")


def controls(view, source, proof, paths, users):
    text, lo, ends, code = view
    for fde, _, _ in proof["callbacks"]:
        ins, j = call_to(view, int(fde, 16), 102, NONE)
        at = ins[j-1].address + ins[j-1].disp_offset - lo
        # Expose one different callback destination while retaining instruction shape.
        bad = text[:at] + bytes([text[at] ^ 8]) + text[at+1:]
        reject(lambda: placement((bad, lo, ends, code), source))
    end = int(proof["interval"][1], 16)
    for d in (-8, 8):
        altered = dict(code)
        for a in (end, end+24):
            require(a+d not in code, "test collision")
            altered[a+d] = altered.pop(a)
        reject(lambda: placement((text, lo, ends, altered), source))
    # Every omitted exterior hub record makes the separate elimination ambiguous.
    hub = [s for s, name in paths.items() if name == DB]
    for p in hub:
        if p in users:
            reject(lambda: complement(paths, {a: v for a, v in users.items() if a != p}))
        else:
            reject(lambda: complement({a: name for a, name in paths.items() if a != p}, users))
    decoy, = [p for p, name in paths.items() if name == BASE and len(users[p]) == 1 and
              users[p][0][2:] == ["rdx", hex(WRITE)]]
    forged = deepcopy(users)
    forged[decoy].append(["unrelated", "extra", "rdx", hex(WRITE)])
    reject(lambda: complement(paths, forged))
    return dict(callback_mutations=2, debug_movements=2, omitted_hub_witnesses=len(hub),
                marker_decoy=hex(decoy))


def reveal(img, source, prediction, paths):
    table = {s: a for s, k, a in rela(img) if k == 8}
    require(not set(paths).intersection(table.values()), "pointer to another source descriptor")
    outside = {}
    for slot, filename in sorted(paths.items()):
        off = img._offset(".data.rel.ro", slot)
        raw, n, line, col = struct.unpack_from("<QQII", img.data, off)
        require(raw == 0 and n == len(filename) and line > 0 and col > 0, "Location ABI")
        outside[hex(slot)] = dict(file=filename, target=hex(table[slot]), line=line, column=col)
    selected = {}
    for name, caller in source["callers"].items():
        start = blind.NAMES[name]
        body = img.body(start, blind.EXCLUDE[start])
        decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
        decoder.detail = True
        ins = list(decoder.disasm(body, start))
        for f in caller["fields"]:
            at = f["offset"]
            i, = [j for j, v in enumerate(ins) if v.address+v.disp_offset == start+at and v.disp_size == 4]
            lea = ins[i]
            reg = lea.op_str.split(",")[0]
            slot = prediction[start, at]
            require(rip(lea, "lea") == slot and lea.bytes[:3].hex() == f["lea"][:6],
                    "wrong displacement or register")
            require(paths[slot] == f["location"][0], "wrong file")
            obs = outside[hex(slot)]
            require(f["location"][1:] != [obs["line"], obs["column"]], "unexpected source equality")
            j = next(j for j in range(i+1, i+8) if ins[j].mnemonic == "call")
            aliases = {"rdx": {"rdx", "edx", "dx", "dh", "dl"},
                       "rdi": {"rdi", "edi", "di", "dil"},
                       "r8": {"r8", "r8d", "r8w", "r8b"}}
            require(all(not aliases[reg].intersection(arg.reg_name(x) for x in arg.regs_access()[1])
                        for arg in ins[i+1:j]), "argument overwritten")
            fn = table[rip(ins[j], "call")]
            require((reg, fn) in [("rdx", WRITE), ("r8", RESULT), ("rdi", NONE)],
                    "wrong caller argument")
            selected[f"{start:#x}+{at:#x}"] = dict(slot=hex(slot), lea=lea.bytes.hex(),
                                                   register=reg, call=hex(ins[j].address), callee=hex(fn))
    require(len(selected) == 5, "incomplete reveal")
    return dict(slots=outside, code=selected)


def uses(view):
    # The tracked argument is copied twice in touch. It isn't dereferenced by either writer.
    ins, j = call_to(view, WRITE, 281, 0x15024A0)
    trace = {}
    saved = {"rbx", "ebx", "bx", "bl", "bh"}
    rd = {"rdx", "edx", "dx", "dl", "dh"}
    rbx = [(i.address, i.mnemonic, i.op_str) for i in ins
           if saved.intersection(i.reg_name(r) for r in sum(i.regs_access(), []))]
    reads = [i.address for i in ins if rd.intersection(i.reg_name(r) for r in i.regs_access()[0])]
    require(reads == [rbx[1][0]], "pointer read outside the save")
    require([r[1:] for r in rbx] == [("push", "rbx"), ("mov", "rbx, rdx"),
                                      ("mov", "r8, rbx"), ("pop", "rbx")] and
            ins[j-1].address == rbx[2][0], "writer forwarding")
    trace["touch"] = dict(save=hex(rbx[1][0]), forward=hex(rbx[2][0]), call=hex(ins[j].address),
                          slot=hex(rip(ins[j], "call")), target=hex(0x15024A0))
    stream = instructions(view, 0x15024A0, 561)
    require(stream[-1].address + stream[-1].size == 0x15024A0 + 561 and
            not any(i.reg_name(k).startswith("r8") for i in stream for k in sum(i.regs_access(), [])),
            "downstream writer has an R8 use")
    trace["writer_instruction_count"] = len(stream)
    # Follow both panic routes up to the record passed to the panic entry.
    for fde, size, dst, pattern in [(NONE, 25, 0x1680E60, "rdx, rdi"),
                                    (RESULT, 82, 0x1680E80, "rdx, r8"),
                                    (0x1680E60, 18, 0x1680E80, None),
                                    (0x1680E80, 44, 0x5C826C0, "qword ptr [rbp - 0x20], rdx")]:
        seq, k = call_to(view, fde, size, dst)
        writes = [i for i in seq[:k] if any(i.reg_name(x) in ("rdx", "edx") for x in i.regs_access()[1])]
        if fde in (NONE, RESULT):
            require(len(writes) == 1 and writes[0].op_str == pattern, "panic forwarding")
        else:
            require(not writes, "panic argument clobber")
        if pattern:
            move, = [i for i in seq[:k] if i.mnemonic == "mov" and i.op_str == pattern]
        trace[hex(fde)] = dict(move=hex(move.address) if pattern else None,
                              call=hex(seq[k].address), target=hex(dst))
    return trace


def corruption(view, trace):
    text, lo, ends, code = view
    for side, edge in [("touch", "save"), ("touch", "forward"),
                       (hex(NONE), "move"), (hex(RESULT), "move")]:
        # Flip the reg bit in the ModRM of the three-byte register-to-register MOV.
        pc = int(trace[side][edge], 16)
        at = pc-lo+2
        require(text[at-1] == 0x89 and text[at] >= 0xc0, "control MOV shape")
        reject(lambda: uses((text[:at]+bytes([text[at] ^ 8])+text[at+1:], lo, ends, code)))
    return 4


def audit(link):
    data = NODE.read_bytes()
    require(digest(data) == blind.SHA, "not Linux node #115")
    img = Image(data)
    require(".symtab" not in img.secs and ".strtab" not in img.secs, "unstripped target")
    view = project(img)
    source = clean_source(link)
    prediction, proof = placement(view, source)
    paths = path_view(img)
    require(Counter(paths.values()) == {DB: 7, BASE: 7}, "filename reference count")
    users, rejected = exterior(view, paths)
    hub, marker = complement(paths, users)
    a, b = order(source)
    require(hub == [prediction[k] for k in a] and all(marker == prediction[k] for k in b),
            "independent address tests disagree")
    removed = exposure_control(img, view, paths)
    negatives = controls(view, source, proof, paths, users)
    trace = uses(view)
    negatives["wrong_forwarding"] = corruption(view, trace)
    results = reveal(img, link, prediction, paths)
    return dict(node=blind.SHA, removed_relocations=removed, bracket=proof,
                exterior={hex(p): sorted(v) for p, v in sorted(users.items())},
                rejected_displacements=rejected, controls=negatives, reveal=results, uses=trace)


if __name__ == "__main__":
    print(json.dumps(audit(json.loads((B/"natural.link.json").read_text())), indent=2))

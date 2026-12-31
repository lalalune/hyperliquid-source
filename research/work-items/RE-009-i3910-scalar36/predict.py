"""Derive all references from disjoint callers, helper signatures, constants and loader data."""
from dispatch import dispatch
from pathlib import Path
import json
import struct
import sys

from outside import View, WORK, STARTS, DIGEST, TARGET, check, one, sha, word, at_target, call_sites
from outside import instructions

# Linked runtime signatures from RE-009-i3910-value-drops/helpers.py.
RUNTIME = {
    "_rjem_sdallocx": ("RE-002-node115-jemalloc-source-link", 84307, 165),
    "panic_in_cleanup": ("RE-002-node115-sysroot-call-link", 3181, 20),
    "rust_eh_personality": ("RE-002-node115-std-vtable-link", 4788, 1439),
}


def runtime(v):
    answer = {}
    for token, (item, off, size) in RUNTIME.items():
        raw = (WORK/item/"linked-code.bin").read_bytes()[off:off+size]
        text = v.parts[".text"]
        i = text.index(raw)
        pc = v.base[".text"]+i
        check(len(raw) == size and text.find(raw, i+1) < 0 and v.sizes[pc] == size, "runtime signature")
        slot = one(k for k, d in v.dyn.items() if d == pc)
        check((slot in v.got) == (token != "rust_eh_personality"), "relative slot type")
        answer[token] = dict(va=pc, slot=slot, sha256=sha(raw), size=size)
    stub, slot = one(v.plt.items())
    answer["_Unwind_Resume"] = dict(va=stub, slot=slot)
    return answer


def candidates(v, obj):
    return v.matches(bytes.fromhex(obj["body"]), [r[0] for r in obj["fields"]])


def argument(v, pc, off):
    return at_target(v.at(pc+off, 4), pc+off, 0)



def link(obj, pc, addresses):
    body = bytearray.fromhex(obj["body"])
    check(len(addresses) == len(obj["fields"]), "placement arity")
    for (off, _, _, add), addr in zip(obj["fields"], addresses, strict=True):
        check(add == -4 and body[off:off+4] == bytes(4), "nonzero compiler field")
        struct.pack_into("<i", body, off, addr+add-pc-off)
    return bytes(body)


def frames(v, obj, rt, code, pc):
    layout = v.layout[pc]
    sites = call_sites(bytes.fromhex(obj["lsda"]), code)
    f, cie, table = (layout[k] for k in ("frame", "cie", "lsda"))
    cf = bytearray.fromhex(obj["cie"])
    check(cf[19:23] == bytes(4), "CIE reference")
    struct.pack_into("<i", cf, 19, rt["rust_eh_personality"]["slot"]-cie-19)
    check(v.at(cie, len(cf), ".eh_frame") == cf, "external personality/CIE")
    ff = bytearray.fromhex(obj["fde"])
    check(ff[8:12] == bytes(4) and word(ff, 12) == len(obj["body"])//2 and
          ff[16:21] == b"\x04"+bytes(4), "FDE geometry")
    # Only DW_CFA_nop padding at the end may change.
    length = layout["frame_size"]
    check(len(ff)-4 <= length <= len(ff)+4 and not any(ff[length:]), "nontrivial CFI change")
    ff = (ff+bytes(4))[:length]
    struct.pack_into("<IIi", ff, 0, length-4, f+4-cie, pc-f-8)
    struct.pack_into("<i", ff, 17, table-f-17)
    base = v.base[".eh_frame_hdr"]
    row = struct.pack("<ii", pc-base, f-base)
    return dict(**layout, search_hex=row.hex(), fde_hex=ff.hex(), lsda_hex=obj["lsda"],
                cie_hex=cf.hex(), call_sites=sites)



KEYS = ("cold", "display", "format", "eprint", "error", "error", "_Unwind_Resume", "panic_in_cleanup")
KINDS = (9, 9, 2, 9, 4, 4, 4, 9)
# Linked *compiler* excerpts and field locations of four other widths from
# RE-009-node115-abci-low-root-writers. No old target records are loaded.
OTHERS = {
    4: (171, 166, (73, 102, 114, 125, 134, 148, 156, 162)),
    16: (506, 180, (82, 114, 126, 137, 147, 162, 170, 176)),
    20: (686, 194, (96, 128, 140, 151, 161, 176, 184, 190)),
    32: (880, 198, (100, 132, 144, 155, 165, 180, 188, 194)),
}


def exterior(v, objects):
    stash = (WORK/"RE-009-node115-abci-low-root-writers/bodies.bin").read_bytes()
    shapes = {}
    for width, role in [(1, "byte"), (8, "word")]:
        obj = objects[role]
        shapes[width] = (bytes.fromhex(obj["body"]), [o for o, *_ in obj["fields"]])
    for width, (offset, n, fields) in OTHERS.items():
        raw = bytearray(stash[offset:offset+n])
        for off in fields:
            raw[off:off+4] = bytes(4)
        shapes[width] = raw, fields
    proofs = []
    for width, (raw, fields) in sorted(shapes.items()):
        matches = v.matches(raw, fields)
        for pc in matches:
            ins = {i.address+i.size-pc-4: i for i in v.code(pc) if i.size >= 5}
            for off, kind in zip(fields, KINDS, strict=True):
                i = ins[off]
                check((kind == 9 and "rip" in i.op_str) or
                      (kind == 4 and i.mnemonic == "call" and i.bytes[0] == 0xe8) or
                      (kind == 2 and i.mnemonic == "lea" and "rip" in i.op_str), "peer reference type")
            proofs.append(dict(width=width, pc=pc, size=len(raw), compiler_sha256=sha(raw), offsets=fields,
                               targets=[argument(v, pc, o) for o in fields]))
    check(len(proofs) == 13 and len({r["width"] for r in proofs}) == 6 and
          not candidates(v, objects["double"]), "external census")
    return proofs


def consensus(rows):
    # The 4-, 16-, 20- and 32-byte specialists alone must suffice.
    narrow = one({tuple(row["targets"]) for row in rows if row["width"] not in (1, 8)})
    check(all(row["targets"] == list(narrow) for row in rows), "shared references disagree")
    check(narrow[4] == narrow[5], "normal and cleanup release")
    return dict(zip(KEYS, narrow, strict=True))


def choose(v, obj, rt):
    proofs = exterior(v, obj)
    bindings = consensus(proofs)
    for item in proofs:
        check(consensus([r for r in proofs if r != item]) == bindings, "held-out peer")
    cold = one(candidates(v, obj["cold"]))
    check(one(k for k in v.got if v.dyn.get(k) == cold) == bindings["cold"], "unique cold write")
    for key in ("cold", "display", "eprint"):
        ptr = bindings[key]
        dest = v.dyn[ptr]
        check(ptr in v.got and one(k for k in v.got if v.dyn.get(k) == dest) == ptr, "unique GOT")
        rt[key] = dict(va=dest, size=v.sizes[dest], slot=ptr, sha256=sha(v.at(dest, v.sizes[dest])))
    literal = one({bytes.fromhex(obj[k]["diagnostic"]) for k in ("byte", "word", "double")})
    check(one(v.literal(literal)) == bindings["format"], "unique compiled diagnostic")
    check(rt["panic_in_cleanup"]["slot"] == bindings["panic_in_cleanup"] and
          rt["_Unwind_Resume"]["va"] == bindings["_Unwind_Resume"], "panic and unwind anchors")
    helper = obj["error"]
    copies = candidates(v, helper)
    check(bindings["error"] in copies and len(copies) == 77, "Error family")
    addr = [rt[k]["slot" if kind == 9 else "va"] for _, k, kind, _ in helper["fields"]]
    for pc in copies:
        check(link(helper, pc, addr) == v.at(pc, len(helper["body"])//2), "Error destructor mismatch")
    return bindings, proofs, copies


def predict(v, objects):
    mapping, evidence = dispatch(v)
    rt = runtime(v)
    bindings, witnesses, alternatives = choose(v, objects, rt)
    planned = {}
    for pc in STARTS:
        role = mapping[pc]
        obj = objects[role]
        code = instructions(bytes.fromhex(obj["body"]), 0)
        check(code[2].mnemonic == {"byte": "movzx", "word": "mov", "double": "movsd"}[role] and
              "[rdi]" in code[2].op_str, "visitor input type")
        bound = [bindings[key] for key in KEYS]
        placed = link(obj, pc, bound)
        rows = []
        ins = {i.address+i.size-4: i for i in code if i.size >= 5}
        for (off, name, kind, add), key, required, dest in zip(obj["fields"], KEYS, KINDS, bound, strict=True):
            i = ins[off]
            check(kind == required and at_target(placed, pc, off) == dest, "operand")
            check((kind == 2 and i.mnemonic == "lea") or (kind == 9 and "rip" in i.op_str) or
                  (kind == 4 and i.bytes[0] == 0xe8 and i.mnemonic == "call"), "instruction class")
            rows.append(dict(offset=off, name=name, kind=kind, addend=add, role=key, to=dest,
                             site=i.address, displacement=word(placed, off)))
        planned[hex(pc)] = dict(role=role, start=pc, body_sha256=sha(placed), placed=placed.hex(), fields=rows,
                                metadata=frames(v, obj, rt, code, pc))
    return dict(target=DIGEST, omitted=v.omit, runtime=rt, bindings=bindings, witnesses=witnesses,
                error_choices=alternatives, dispatch=evidence, plans=planned)


def run(objects):
    check(sha(TARGET.read_bytes()) == DIGEST, "Linux #115 digest")
    result = None
    for fill in (0x55, 0xcc):
        v = View(fill, objects)
        test = predict(v, objects)
        check(result is None or result == test, "projection dependent")
        result = test
        del v
    return result


if __name__ == "__main__":
    result = run(json.loads(Path(sys.argv[1]).read_bytes()))
    print("PASS two hidden projections", result["target"])
    print("PASS thirteen external peers", {k: hex(v) for k, v in result["bindings"].items()})
    for pc, row in result["plans"].items():
        print(pc, row["role"], row["body_sha256"])
    Path(sys.argv[2]).write_text(json.dumps(result, indent=2, sort_keys=True)+"\n")

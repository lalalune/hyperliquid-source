"""RE-009 #3910. Resolve the remaining savep<u64> RELA fields offline."""
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/i3910-pair-a"
sys.path.insert(0, str(HERE.parent / "RE-009-i3910-a-snapshot-vectors"))
from verify import Image, SHA, check, rel32, sections, sha

BASE, SIZE, SIB, ELEMENT = 0x422F320, 834, 0x422F030, 0x41D2670
SAVE = HERE.parent / "RE-009-node115-checkpoint-savep"
WAVE = HERE.parent / "RE-009-i3910-storage-relocations-wave4"
TOKEN = HERE.parent / "RE-001-i3914-l1-shared-rebuild-token-pair"
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def reserve():
    # Two ordinary instantiations keep the shared RawVec helper generic.
    lib = WORK / "reserve.rlib"
    cmd = ["rustc", "+1.95.0", "--edition=2021", "--crate-name=storage_capacity",
           "--crate-type=rlib", "-Copt-level=3", "-Ccodegen-units=16",
           "-Coverflow-checks=yes", str(HERE.relative_to(ROOT) / "reserve.rs"), "-o", str(lib.relative_to(ROOT))]
    print(*cmd)
    subprocess.run(cmd,
                   cwd=ROOT, check=True, env=dict(os.environ, TMPDIR=str(WORK)))
    hits = []
    for member in subprocess.check_output(["ar", "t", lib], text=True).splitlines():
        if not member.endswith(".o"):
            continue
        obj = subprocess.check_output(["ar", "p", lib, member])
        table = {s["name"]: obj[s["offset"]:s["offset"] + s["size"]] for s in sections(obj)}
        for name, body in table.items():
            if not name.startswith(".text.") or "do_reserve_and_handle" not in name:
                continue
            fields = []
            for off, info, add in struct.iter_unpack("<QQq", table[".rela" + name]):
                i = struct.unpack_from("<I", table[".symtab"], 24 * (info >> 32))[0]
                symbol = table[".strtab"][i:].split(b"\0", 1)[0].decode()
                fields.append(dict(offset=off, kind=info & 0xffffffff, addend=add, width=4, symbol=symbol))
            hits.append((body, fields, name))
    (body, fields, name), = hits
    check([(r["offset"], r["kind"]) for r in fields] == [(19, 9), (96, 4), (138, 9)], "reserve RELA")
    check(all(role in r["symbol"] for r, role in zip(fields, ["handle_error", "finish_grow", "handle_error"])), "reserve calls")
    return body, fields, name


def decode(body, va):
    ops = list(MD.disasm(body, va))
    check(sum(i.size for i in ops) == len(body), "incomplete disassembly")
    return ops


def fields_of(body, va, fields):
    ops = {i.address + i.size - va - 4: i for i in decode(body, va)}
    covered = set()
    for r in fields:
        off = r["offset"]
        ins = ops[off]
        check((r["width"], r["addend"]) == (4, -4), "RELA shape")
        check(ins.imm_size == 4 and ins.mnemonic == "call" if r["kind"] == 4 else
              ins.disp_size == 4 and "rip" in ins.op_str and
              (ins.mnemonic, r["kind"]) in (("lea", 2), ("call", 9), ("jmp", 9)), "operand")
        covered.update(range(off, off + 4))
    check(len(covered) == len(fields) * 4, "overlap")
    return covered


def relocate(body, va, mapping):
    out = bytearray(body)
    for off, dest in mapping.items():
        struct.pack_into("<i", out, off, dest - (va + off + 4))
    return bytes(out)


def predict(img, source, symbols, sib, token, decimal, fresh):
    # Only disjoint FDEs may supply destinations. No caller bytes or archived target bindings.
    def other(va, length):
        check(va + length <= BASE or va >= BASE + SIZE, "self witness")
        check(img.frames[va]["end"] == va + length, "witness FDE")
        return img.read(".text", va, length)

    def witness(va, raw, relas):
        native = other(va, len(raw))
        mask = fields_of(raw, va, relas)
        check(all(a == b or j in mask for j, (a, b) in enumerate(zip(raw, native))), "witness code")
        return {r["offset"]: rel32(native, va, r["offset"]) for r in relas}

    def nearest(raw, relas):
        mask = fields_of(raw, 0, relas)
        matches = []
        for va, frame in img.frames.items():
            if frame["end"] - va != len(raw) or not (frame["end"] <= BASE or va >= BASE + SIZE):
                continue
            data = other(va, len(raw))
            if all(a == b or j in mask for j, (a, b) in enumerate(zip(raw, data))):
                matches.append(va)
        matches.sort(key=lambda a: abs(a - BASE))
        check(len(matches) >= 2 and abs(matches[0] - BASE) < abs(matches[1] - BASE), "nearest tie")
        return matches

    sraw, srel, snames = sib
    shared = witness(SIB, sraw, srel)
    by_name = {snames[k]: (k, val) for k, val in shared.items()}
    selected = {}
    for off, name in symbols.items():
        if name in by_name:
            k, dest = by_name[name]
            selected[off] = (dest, f"savep sibling field {SIB+k:#x}")
    check(set(selected) == {251, 261, 498, 532, 642, 743}, "shared symbols")
    traw, trel = token
    calls = witness(ELEMENT, traw, trel)
    uint = [calls[r["offset"]] for r in trel if r["symbol"] == "rmp::encode::uint::write_uint"]
    check(len(uint) == 2 and uint[0] == uint[1] and "uint10write_uint" in symbols[340], "uint disagreement")
    selected[340] = (uint[0], "unsigned element PLT32 fields +141 and +214")
    check(symbols[432] == ".text." + decimal[2] and "do_reserve_and_handle" in symbols[673], "helper symbols")
    candidates = {}
    for off, (raw, relas, name) in [(432, decimal), (673, fresh)]:
        hits = nearest(raw, relas)
        selected[off] = (hits[0], "nearest matching complete FDE")
        candidates[str(off)] = [hex(a) for a in hits]
    check(img.read(".rodata", selected[251][0], 3) == b"rmp", "extension")
    dests = {k: v[0] for k, v in selected.items()}
    rows = []
    for k, (addr, why) in sorted(selected.items()):
        dst = img.got[addr] if k in (498, 532) else addr
        if k != 251:
            check(dst in img.frames, "not an entry")
        rows.append(dict(offset=k, symbol=symbols[k], operand=hex(addr), destination=hex(dst), basis=why))
    return relocate(source, BASE, dests), rows, candidates, dests


def run():
    WORK.mkdir(parents=True, exist_ok=True)
    img = Image(ROOT / "artifacts/node/115/hl-node", target=True)
    check(img.frames[BASE]["end"] == BASE + SIZE, "caller FDE")
    restore = img.frames[0x44681e0]
    check(restore["end"] == 0x4468b62, "restore FDE")
    call, = [i for i in decode(img.read(".text", restore["start"], restore["end"] - restore["start"]),
                               restore["start"]) if i.address == 0x446878f]
    check(call.bytes[0] == 0xe8 and call.operands[0].imm == BASE, "restore call")
    save = json.loads((SAVE / "records.json").read_text(encoding="utf-8"))
    wave = json.loads((WAVE / "comparison.json").read_text(encoding="utf-8"))
    tok = json.loads((TOKEN / "records.json").read_text(encoding="utf-8"))
    check(all(d["target_sha256"] == SHA for d in (save, wave, tok)), "target")
    raw = bytes.fromhex((SAVE / "rebuilt.hex").read_text(encoding="utf-8"))
    def original(va):
        r, = [x for x in save["records"] if x["start"] == va]
        p = r["source_offset"]
        code = raw[p:p + r["source_size"]]
        check(sha(code) == r["source_body_sha256"], "source")
        names = {f["offset"]: ref["symbol"] for f, ref in zip(r["relocations"], r["references"], strict=True)}
        return code, r["relocations"], names, r["symbol"]

    code, relas, names, _ = original(BASE)
    index = json.loads((ROOT / "research/byte-windows.json").read_text(encoding="utf-8"))
    reg, = [x for x in index["windows"] if x["start"] == BASE]
    check(reg["component"] == "storage" and reg["end"] == BASE + SIZE, "registry scope")
    row, = [r for r in wave["records"] if r["id"] == reg["id"]]
    p = row["source_offset"]
    prior = (WAVE / "placed.bin").read_bytes()[p:p + SIZE]
    check(sha(prior) == row["source_body_sha256"] == reg["source"]["body_sha256"], "registry baseline")
    old = {r["offset"]: int(r["predicted_va"], 16) for r in row["placed"]}
    check(relocate(code, BASE, old) == prior, "Wave 4 replay")
    pending = row["relocations"]
    check(len(old) == len(pending) == 9 and [r for r in relas if r["offset"] not in old] == pending, "partition")
    fields_of(code, BASE, relas)
    w, = [w for w in tok["windows"] if int(w["start"], 16) == ELEMENT]
    check([r["offset"] for r in w["relocations"] if r["symbol"] == "rmp::encode::uint::write_uint"]
          == [141, 214], "element sites")
    token = bytes.fromhex(w["source_hex"]), w["relocations"]
    check(sha(token[0]) == w["source_sha256"], "element source")
    fresh = reserve()
    dec, dr, _, dn = original(0x4301950)
    predicted, rows, options, dests = predict(img, prior, {r["offset"]: names[r["offset"]] for r in pending},
                                             original(SIB)[:3], token, (dec, dr, dn), fresh)
    for k in [642, 743]:
        check(names[k] == ".text.unlikely." + original(dests[k])[3], "crossed closure symbol")
    reserve_va = dests[673]
    helper = img.read(".text", reserve_va, len(fresh[0]))
    links = {k: rel32(helper, reserve_va, k) for k in [19, 96, 138]}
    check(links[19] == links[138] == 0x64df498 and img.got[links[19]] == 0x141e264, "error slot")
    check(relocate(fresh[0], reserve_va, links) == helper, "reserve outside fields")
    writer = dests[340]
    writer_ops = decode(img.read(".text", writer, img.frames[writer]["end"] - writer), writer)
    edges = {hex(i.address): i.operands[0].imm for i in writer_ops if i.mnemonic == "call"}
    check(list(edges.values()) == [0x3d51d10, 0x3d51f40, 0x3d520d0] + [links[96]] * 2 + [reserve_va] * 3,
          "width/growth edge disagreement")
    # Compare only after fixing all predictions.
    target = img.read(".text", BASE, SIZE)
    check(predicted == target and sha(target) == reg["target_body_sha256"], "full caller")
    check(set(dests) == {r["offset"] for r in pending}, "unresolved field")
    equal = [sum(a == b for a, b in zip(x, target, strict=True)) for x in (code, prior, predicted)]
    print("caller", hex(BASE), "bytes", SIZE, "original / wave4 / placed", equal, "masks 0")
    print("reserve", hex(reserve_va), "bytes", len(helper), "matched outside 3 RELAs")
    print("restore", hex(call.address), call.bytes.hex(), "->", hex(BASE))
    print("writer", hex(writer), "direct calls", len(edges), "body identity open")
    for r in rows:
        print("+%d" % r["offset"], r["basis"], r["operand"], "->", r["destination"])
    for off in dests:
        check(relocate(prior, BASE, {**dests, off: dests[off] + 1}) != target, "shift undetected")
    wrong = {340: 0x25e9c70, 432: int(options["432"][1], 16), 673: int(options["673"][1], 16),
             642: dests[743], 498: dests[532]}
    for off, dst in wrong.items():
        check(relocate(prior, BASE, {**dests, off: dst}) != target, "alternate accepted")
    for j in range(SIZE):
        bad = bytearray(target)
        bad[j] ^= 1
        check(predicted != bad, "flip undetected")
    check(predicted != target[1:] and predicted != target[:-1], "extent")
    print("rejected 9 destination shifts, 5 alternatives, 834 flips and 2 truncations")
    inputs = [SAVE / "records.json", SAVE / "rebuilt.hex", WAVE / "comparison.json", WAVE / "placed.bin",
              TOKEN / "records.json", HERE / "reserve.rs", HERE.parent / "RE-009-i3910-a-snapshot-vectors/verify.py",
              ROOT / "tools/elf_index.py", ROOT / "tools/fde_extents.py"]
    result = dict(target_sha256=SHA, inputs={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in inputs},
                  restore=restore, inbound=dict(site=hex(call.address), code=call.bytes.hex()), caller=img.frames[BASE], registry=reg["id"], raw_equal_bytes=equal,
                  original_hex=code.hex(), wave4_hex=prior.hex(), placed_hex=predicted.hex(),
                  target_sha256_body=sha(target), masks=[], old_fields=row["placed"], remaining=pending,
                  resolved=rows, nearest_candidates=options, wrong_destinations={str(k):hex(a) for k,a in wrong.items()},
                  reserve=dict(section=fresh[2], source_hex=fresh[0].hex(), relocations=fresh[1],
                               target_hex=helper.hex(), bindings=links),
                  witnesses=[img.frames[a] for a in [SIB, ELEMENT, writer, reserve_va, dests[432]]],
                  writer_calls={k:hex(v) for k,v in edges.items()})
    return json.dumps(result, indent=2) + "\n"


if __name__ == "__main__":
    print(HERE.name, SHA, "capstone", capstone.__version__)
    record = HERE / "records.json"
    output = run()
    if sys.argv[1:] == ["--record"]:
        record.write_text(output, encoding="utf-8")
    else:
        check(len(sys.argv) == 1 and output == record.read_text(encoding="utf-8"), "record drift")
    print("PASS")

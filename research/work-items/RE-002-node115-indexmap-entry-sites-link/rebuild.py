"""Place IndexMap entry and get wrappers through callers and adjacent lookup pairs."""
from bisect import bisect_left
from collections import defaultdict
from pathlib import Path
import argparse
import json
import runpy
import struct

import capstone

PACKET = Path(__file__).resolve().parent
H = runpy.run_path(str(PACKET.parent / "RE-002-node115-indexmap-hash-calls-link/rebuild.py"))
P, G, V, Z, S, T, F, digest, fields, require, read = (
    H[k] for k in ("P", "G", "V", "Z", "S", "T", "F", "digest", "fields", "require", "read")
)
HASH_REPORT = "3dfbb7f69c1bb23ee3d1e68a77e4ff5a3ea2d5ba9ab67211a2ca5a8a1c632cc3"
ENTRY = "f30187db12bfc493d85640453f9887cfe64ff0a7f1d24141d0d3ae6b0e0c8046"
GET = "8d524363852cccac7cfe7e35fbf47fb26d25f291912f77695c8b738fd4ce0f54"


def sources(p, args):
    release, _ = V["versions"](p, args)
    marker = release["2.10.0"]["markers"][0]
    require((marker["file"], marker["line"], marker["column"]) == ("src/map.rs", 762, 26), "get")
    history = (H["PACKET"] / "linked-comparison.json").read_bytes()
    reg = args.registry.read_bytes()
    require(digest(history) == HASH_REPORT and digest(reg) == P["REGISTRY"] and
            digest((P["PACKET"] / "probe.rs").read_bytes()) == P["PROBE"], "source pins")
    p.rows, p.got_options, layout = {}, {}, {}
    for row in json.loads(reg)["windows"]:
        key = row["source"]["body_sha256"]
        if row["target"] != "node115" or key not in (ENTRY, GET):
            continue
        v = row["start"]
        body, refs = H["archived"](row, None)
        require(row["end"] == p.frames[v] == v + len(body) and layout.setdefault(key, refs) == refs, "original row")
        p.rows[v] = dict(row, alternate_id=row["id"])
    require(len(p.rows) == 4, "complete two template cohort")
    own, _ = T["objects"](sorted(args.probe.glob("indexmap_probe.indexmap_probe.*.rcgu.o")))
    p.symbols, _ = T["objects"]([f for crate in ("core", "alloc")
                                 for f in sorted(args.deps.glob(f"hl_w20_vd_bin*-*.{crate}-*.rcgu.o"))])
    p.symbols.update(own)
    compiled, choices = {}, {}
    for name, (obj, sym) in sorted(own.items()):
        if sym["st_info"]["type"] != "STT_FUNC" or not any(q in name for q in ("5entry17h", "3get17h")):
            continue
        code = obj.get_section(sym["st_shndx"]).data()
        key = digest(code)
        if key not in layout:
            continue
        refs = fields(obj, sym)
        require(not sym["st_value"] and sym["st_size"] == len(code) and
                [(j, k, a, 4) for j, k, a, s in refs] == layout[key] and
                all(code[j:j+4] == bytes(4) and a == -4 for j, k, a, s in refs), "unlinked compiler bytes")
        calls = [s for _, k, _, s in refs if k == 4]
        hs, fs = calls
        hm, ht, hashes = p.function(obj, hs)
        raw_hash = hm.get_section(ht["st_shndx"]).data()
        require(len(raw_hash) == 363 and raw_hash[108:113] == bytes.fromhex("ba14000000") and
                set(hashes) == {r["start"] for r in json.loads(history)["records"]
                                if r["unlinked_sha256"] == digest(raw_hash)}, "20-byte key hashes")
        fm, ft = p.resolve(obj, fs)
        raw_find = fm.get_section(ft["st_shndx"]).data()
        require("4find17h" in fm.get_section(ft["st_shndx"]).name, "lookup role")
        ops = {q: (m, a) for q, size, m, a in p.md.disasm_lite(raw_find, 0)}
        if key == GET:
            require(ops[139] == ("lea", "rdi, [rdi + rdi*4]") and V["key_for"](p, obj, refs[2][3]) ==
                    (V["MAP"], 762, 26), "five-word bucket lookup")
            stride = 40
        elif ops.get(139) == ("imul", "rdi, rdi, 0x38"):
            stride = 56
        elif ops.get(139) == ("lea", "rdi, [rdi + rdi*2]") and ops.get(143) == ("shl", "rdi, 5"):
            stride = 96
        else:
            continue
        finds = p.function(obj, fs)[2]
        basis = dict(hashes=sorted(hashes), finds=sorted(finds), hash_source=digest(raw_hash),
                     find_source=digest(raw_find), stride=stride)
        require(choices.setdefault(stride, basis) == basis, "unique call shapes by stride")
        compiled.setdefault(stride, (obj, sym, code, refs))
    require(set(choices) == {40, 56, 96}, "three compatible bucket layouts")
    return compiled, choices, marker["addresses"]


def consumers(p, sites):
    result = defaultdict(list)
    for q, fn, v in sites:
        if v not in p.rows:
            continue
        _, ops = G["N"]["disassemble"](p, fn)
        if p.rows[v]["source"]["body_sha256"] == GET:
            require(ops[q+5] == ("test", "rax, rax") and ops[q+8][0] == "je" and
                    ops[q+10] == ("mov", "rax, qword ptr [rax]"), "read of optional value")
            result[v].append(dict(caller=fn, site=q, load=q+10, stride=40))
            continue
        move = ops[q+5]
        require(move == ("mov", "rdi, r15") or
                (move[0] == "lea" and move[1].startswith("rdi, [rsp + ")), "forward entry")
        call = q + (8 if move[0] == "mov" else 10)
        require(ops[call][0] == "call", "immediate consumer")
        consumer = int(ops[call][1], 16)
        require(consumer in p.frames and consumer not in p.rows, "outside consumer")
        _, body = G["N"]["disassemble"](p, consumer)
        matches = []
        for s, instr in body.items():
            if instr == ("imul", "rax, rdi, 0x38"):
                matches.append((s, 56))
            for dest, src in (("rcx", "r15"), ("rax", "rdi")):
                if instr == ("lea", f"{dest}, [{src} + {src}*2]") and body.get(s+4) == ("shl", f"{dest}, 5"):
                    matches.append((s, 96))
        stride, = {value for _, value in matches}
        result[v].append(dict(caller=fn, site=q, transfer=call, consumer=consumer, multiply=[s for s, _ in matches], stride=stride))
    require(set(result) == set(p.rows), "every wrapper consumed")
    return result

def compare(args):
    p = S["Placement"](args.deps)
    p.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    compiled, choices, locations = sources(p, args)
    hashes, = {tuple(c["hashes"]) for c in choices.values()}
    finds = {d for c in choices.values() for d in c["finds"]}
    sites = H["outside"](p, set(hashes) | finds | set(p.rows))
    uses = consumers(p, sites)
    pairs, previous = [], {}
    for q, fn, dst in sites:
        if dst in hashes:
            previous[fn] = (q, dst)
        if dst in finds and fn in previous:
            s, h = previous[fn]
            if 0 < q - s < 96:
                pairs.append((fn, s, h, q, dst))
    landmarks = V["witness"](p, locations)
    predicted, sources_by_key, info, alternate = {}, {}, {}, []
    for v, row in sorted(p.rows.items()):
        key = row["source"]["body_sha256"]
        stride, = {item["stride"] for item in uses[v]}
        group = choices[stride]
        obj, sym, body, refs = compiled[stride]
        require(digest(body) == key, "caller specialization")
        sources_by_key[key] = compiled[stride]
        distance = min(abs(h - v) for h in hashes)
        h, = [h for h in hashes if abs(h - v) == distance]
        nearby = sorted((x for x in pairs if x[2] == h and x[4] in group["finds"]),
                        key=lambda x: abs(x[3] - v))
        by_fn = {}
        for x in nearby:
            by_fn.setdefault(x[0], x)
        witness = list(by_fn.values())[:3]
        f, = {x[4] for x in witness}
        require(len(witness) == 3, "three nearest distinct outside caller pairs")
        proposed = [F["field"](refs[0], "callee", h, dict(nearest_of=hashes)),
                    F["field"](refs[1], "callee", f, dict(stride=stride, pairs=witness))]
        for r, options, pick in ((refs[0], hashes, h), (refs[1], finds, f)):
            alternate.extend((v, r[0], other) for other in sorted(set(options) - {pick}))
        info[v] = dict(uses=uses[v], bucket_layout=stride, member=obj.filename, symbol=T["report_name"](sym.name))
        if key == GET:
            i = bisect_left(landmarks, (v,))
            bracket = landmarks[i-1:i+1]
            loc, = {x[2] for x in bracket}
            require(len(bracket) == 2, "bracketed get descriptor")
            table = {(V["MAP"], 762, 26): loc}
            proposed.extend(V["link"](p, obj, r, table, None, {}) for r in refs[2:])
            info[v]["bracket"] = bracket
            alternate.extend((v, refs[2][0], x) for x in locations if x != loc)
        predicted[v] = proposed, []
    # All predictions are frozen. Measure and challenge them without masks.
    for v, row in p.rows.items():
        source = sources_by_key[row["source"]["body_sha256"]][2]
        native = read(p.text, v, len(source))
        row["original_equal"] = sum(a == b for a, b in zip(source, native))
    rejected = []
    for v, pos, other in alternate:
        raw = struct.pack("<i", other - v - pos - 4)
        require(raw != read(p.text, v + pos, 4), "alternate placement")
        rejected.append(dict(start=v, offset=pos, destination=other, bytes=raw.hex()))
    inputs = dict(baseline_sha256=P["REGISTRY"], lock=V["LOCK"], probe=P["PROBE"], hash_report=HASH_REPORT,
                  candidates=choices, support=info, pairs=pairs, rejected=rejected)
    result = Z["X"]["score"](p, sources_by_key, predicted, [], inputs)
    report = json.loads(result["linked-comparison.json"])
    require(len(report["records"]) == 4 and len(result["linked-code.bin"]) == 681, "complete placement")
    for rec in report["records"]:
        v = int(rec["id"].rsplit("-", 1)[1], 16)
        # Entry compiler sections have identical bytes and field layouts.
        # Retain the symbol for the specialization chosen from each consumer.
        rec.update(start=v, end=p.frames[v], member=info[v]["member"], symbol=info[v]["symbol"])
        raw = result["linked-code.bin"][rec["offset"]:rec["offset"] + rec["length"]]
        native = read(p.text, v, p.frames[v] - v)
        require(raw == native, "unmasked comparison")
        for j, b in enumerate(raw):
            require(raw[:j] + bytes([b ^ 1]) + raw[j+1:] != native, "one-bit corruption")
    result["linked-comparison.json"] = (json.dumps(report, sort_keys=True, indent=2) + "\n").encode()
    print(S["TARGET"], len(pairs), "call pairs,", len(rejected), "alternates and 681 bit flips rejected")
    return result

if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry",type=Path)
    parser.add_argument("vd",type=Path)
    parser.add_argument("new",type=Path)
    parser.add_argument("archives",type=Path)
    parser.add_argument("deps",type=Path)
    parser.add_argument("probe",type=Path)
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")

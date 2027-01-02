"""Test two IndexMap insertion adapters against disjoint SipHash and bucket layouts."""
from pathlib import Path
import argparse
import json
import runpy
import struct

import capstone

PACKET = Path(__file__).resolve().parent
H = runpy.run_path(str(PACKET.parent / "RE-002-node115-indexmap-hash-calls-link/rebuild.py"))
P, V, Z, S, T, F, digest, fields, read, require = (
    H[k] for k in ("P", "V", "Z", "S", "T", "F", "digest", "fields", "read", "require")
)
WRAPPER = "3c4aa11f89169015cb5e2b342a9a4616db38375735ba10086fd4d195d2da0c7c"
CORE = "858367b24185863b58dfc7d9160835df5e0a3227065477013658f7bc00986fb4"


def templates(p, args):
    V["versions"](p, args)
    reg = args.registry.read_bytes()
    require(digest(reg) == P["REGISTRY"], "historical registry")
    p.rows, p.got_options, cores = {}, {}, {}
    layout = {}
    for row in json.loads(reg)["windows"]:
        key = row["source"]["body_sha256"]
        if key not in (WRAPPER, CORE) or row["target"] != "node115":
            continue
        raw, refs = H["archived"](row, None)
        v = row["start"]
        require(row["end"] == p.frames[v] == v + len(raw) and layout.setdefault(key, refs) == refs, "original FDEs")
        if key == WRAPPER:
            p.rows[v] = dict(row, alternate_id=row["id"])
            continue
        # The independent Wave 5 archive gives a core-compatible body.
        # Search the complete FDE list, ignoring only its compiler fields.
        mask = {j+i for j, k, a, width in refs for i in range(width)}
        hits = []
        for candidate in p.by_length[len(raw)]:
            native = read(p.text, candidate, len(raw))
            if all(i in mask or a == b for i, (a, b) in enumerate(zip(raw, native, strict=True))):
                hits.append(candidate)
        require(v in hits and row["target_body_sha256"] == digest(read(p.text, v, len(raw))), "Wave 5 core")
        cores[v] = dict(id=row["id"], hits=sorted(hits))
        require(counts(p, raw) == 2, "104-byte argument in both reserve paths")
    require(len(p.rows) == 2 and len(cores) == 3 and
            all(set(group["hits"]) == set(cores) for group in cores.values()), "two wrappers and three cores")
    builds = {f.name.split(".")[0] for f in sorted(args.deps.glob("hl_w20_vd_bin-*.hl_w20_vd_lib-*.rcgu.o"))
              if V["CORE"] in f.read_bytes()}
    prefix, = builds
    paths = sorted(f for f in sorted(args.deps.glob(prefix + ".*.rcgu.o"))
                   if f.name.split(".")[1].startswith(("hl_w20_vd_lib", "core-", "alloc-")))
    p.symbols, _ = T["objects"](paths)
    variants, compiled = [], {}
    for name, (obj, t) in sorted(p.symbols.items()):
        if t["st_info"]["type"] != "STT_FUNC" or "11insert_full17h" not in name:
            continue
        code = obj.get_section(t["st_shndx"]).data()
        if digest(code) != WRAPPER:
            continue
        refs = fields(obj, t)
        require(not t["st_value"] and t["st_size"] == len(code) and
                [(j, k, a, 4) for j, k, a, s in refs] == layout[WRAPPER] and
                all(code[j:j+4] == bytes(4) and a == -4 for j, k, a, s in refs), "original compiler layout")
        owner, inner = p.resolve(obj, refs[-1][3])
        section = owner.get_section(inner["st_shndx"])
        require("IndexMapCore" in section.name and "11insert_full" in section.name and
                counts(p, section.data()) == 2, "matching core layout")
        variants.append(dict(symbol=T["report_name"](name), core_length=section["sh_size"],
                             core_source=digest(section.data())))
        compiled.setdefault(WRAPPER, (obj, t, code, refs))
    require(variants and all(v["core_length"] != 1648 for v in variants), "distinct core specialization")
    return compiled, variants, cores


def counts(p, raw):
    return sum((m, a) == ("mov", "r9d, 0x68") for _, _, m, a in p.md.disasm_lite(raw, 0))

def compare(args):
    p = S["Placement"](args.deps)
    p.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    compiled, variants, cores = templates(p, args)
    obj, sym, code, refs = compiled[WRAPPER]
    constants = []
    for ref in refs[:2]:
        x, y = p.resolve(obj, ref[3])
        value, hits = p.literal(x, y)
        dest, = hits
        require(len(value) == 16, "complete vector constant")
        constants.append(F["field"](ref, "constant", dest, value.hex()))
    helpers = [p.function(obj, r[3]) for r in refs[2:4]]
    hashes, = {tuple(sorted(opts)) for x, y, opts in helpers}
    for x, y, opts in helpers:
        raw = x.get_section(y["st_shndx"]).data()
        require(len(raw) == 471 and not fields(x, y) and
                all(raw == read(p.text, dst, len(raw)) for dst in hashes), "full SipHash candidates")
    sites = H["outside"](p, set(hashes) | set(p.rows))
    predicted, support, alternate = {}, {}, []
    for v in sorted(p.rows):
        callers = [(q, f) for q, f, d in sites if d == v]
        neighbors = {}
        for q, fn, h in sorted((x for x in sites if x[2] in hashes), key=lambda x: abs(x[0] - v)):
            neighbors.setdefault(fn, (q, fn, h))
            if len(neighbors) == 3:
                break
        chosen, = {x[2] for x in neighbors.values()}
        require(len(neighbors) == 3 and len(callers) >= 3, "outside witnesses")
        closest = {min(cores, key=lambda h: abs(h-fn)) for q, fn in callers}
        core, = closest
        require(core == min(cores, key=lambda h: abs(h-v)), "all external callers and wrapper agree")
        proof = dict(outside=list(neighbors.values()), callers=callers, hash=chosen, core=core)
        support[v] = proof
        links = constants.copy()
        for ref, choices, dest in ((refs[2], hashes, chosen), (refs[3], hashes, chosen), (refs[4], cores, core)):
            links.append(F["field"](ref, "callee", dest, proof if dest == core else list(neighbors.values())))
            alternate.extend((v, ref[0], x) for x in sorted(set(choices) - {dest}))
        predicted[v] = links, []
    # Only after placing the whole cohort, score all caller bytes.
    controls = []
    for v, j, alt in alternate:
        trial = struct.pack("<i", alt-v-j-4)
        require(trial != read(p.text, v+j, 4), "alternative callee")
        controls.append(dict(va=v, offset=j, other=alt, bytes=trial.hex()))
    for v, row in p.rows.items():
        native = read(p.text, v, len(code))
        row["original_equal"] = sum(a == b for a, b in zip(code, native, strict=True))
    inputs = dict(lock=V["LOCK"], baseline_sha256=P["REGISTRY"], layouts=variants, cores=cores,
                  core_source=CORE, sip_candidates=hashes, support=support, controls=controls)
    result = Z["X"]["score"](p, compiled, predicted, [], inputs)
    require(len(result["linked-code.bin"]) == 950, "two caller FDEs")
    for r in json.loads(result["linked-comparison.json"])["records"]:
        v = int(r["id"].rsplit("-", 1)[1], 16)
        raw = bytearray(result["linked-code.bin"][r["offset"]:r["offset"]+r["length"]])
        target = read(p.text, v, p.frames[v]-v)
        require(raw == target, "unmasked comparison")
        for i in range(len(raw)):
            raw[i] ^= 1
            require(raw != target, "one-bit corruption")
            raw[i] ^= 1
    print(S["TARGET"], len(variants), "compiler variants,", len(controls), "alternates and 950 bit flips rejected")
    return result

if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry",type=Path)
    parser.add_argument("vd",type=Path)
    parser.add_argument("new",type=Path)
    parser.add_argument("archives",type=Path)
    parser.add_argument("deps",type=Path)
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")

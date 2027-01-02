"""Reconstruct the paired IndexMap read and swap removal on one receiver."""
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
P, V, Z, S, T, F, digest, fields, read, require = (
    H[k] for k in ("P", "V", "Z", "S", "T", "F", "digest", "fields", "read", "require")
)
G = P["G"]
SWAP = "b3f0319965784a16b19f7f602daccfa3c0dc03b03f68db01a34b94f88e96ad51"
GET = "32eafda09e28c7b7598013d6e29d978bcd95d95690c500a89cb7fb7ed0e5cf55"
HASHES = "a385e719cd70467a4d34b58681405eea6ca45adfd13899642281f7a5bfe73a9d"


def templates(p, args):
    releases, _ = V["versions"](p, args)
    reg = args.registry.read_bytes()
    require(digest(reg) == P["REGISTRY"], "historical registry")
    p.rows, p.got_options, archived = {}, {}, {}
    for row in json.loads(reg)["windows"]:
        key = row["source"]["body_sha256"]
        if key not in (SWAP, GET) or row["target"] != "node115":
            continue
        body, layout = H["archived"](row, None)
        v = row["start"]
        require(row["end"] == p.frames[v] == v + len(body), "historical FDE")
        p.rows[v] = dict(row, alternate_id=row["id"])
        archived[key] = v, body, layout
    require(len(p.rows) == 2, "two registered callers")
    prefix, = {f.name.split(".")[0] for f in sorted(args.deps.glob("hl_w20_vd_binh-*.hl_w20_vd_libh-*.rcgu.o"))
               if V["CORE"] in f.read_bytes()}
    paths = sorted(f for f in sorted(args.deps.glob(prefix + ".*.rcgu.o"))
                   if f.name.split(".")[1].startswith(("hl_w20_vd_libh-", "core-", "alloc-")))
    p.symbols, _ = T["objects"](paths)
    choices = defaultdict(list)
    for name, (obj, t) in sorted(p.symbols.items()):
        if t["st_info"]["type"] != "STT_FUNC" or "indexmap3map" not in name:
            continue
        body = obj.get_section(t["st_shndx"]).data()
        key = digest(body)
        if key not in archived:
            continue
        v, original, layout = archived[key]
        refs = fields(obj, t)
        require(not t["st_value"] and t["st_size"] == len(body) and body == original and
                [(j, k, a, 4) for j, k, a, s in refs] == layout and
                all(body[j:j+4] == bytes(4) and a == -4 for j, k, a, s in refs), "original compiler layout")
        choices[key].append((obj, t, body, refs))
    swap, = choices[SWAP]
    require("16swap_remove_full17h" in swap[1].name and len(choices[GET]) == 4, "recompiled methods")
    remove = archived[SWAP][0]
    lookup = archived[GET][0]
    locs = []
    for m in releases["2.10.0"]["markers"][:2]:
        locs.extend((q, fn, dst, m["line"], m["column"]) for q, fn, dst in V["witness"](p, m["addresses"]))
    bracket = sorted(locs, key=lambda r: abs(r[0]-lookup))[:4]
    desc, = {(r[2], r[3], r[4]) for r in bracket}
    require(len({r[1] for r in bracket}) == 4 and min(r[0] for r in bracket) < lookup < max(r[0] for r in bracket)
            and desc[1:] == (762, 26), "neighbouring shared lookups")
    helper, f, hits = p.function(swap[0], swap[3][0][3])
    require("4find17h" in f.name and f["st_size"] == 300 and len(hits) == 2, "two search aliases")
    selected, variants = [], []
    for candidate in choices[GET]:
        obj, sym, code, refs = candidate
        other, g, alternatives = p.function(obj, refs[1][3])
        require(sorted(hits) == sorted(alternatives), "common helper candidates")
        path, line, col = V["key_for"](p, obj, refs[2][3])
        same = f.name == g.name and helper is other
        if same and (line, col) == desc[1:]:
            selected.append(candidate)
        variants.append(dict(name=T["report_name"](sym.name), location=(line, col), same_search=same))
    get, = selected
    require("3get17h" in get[1].name, "shared access")
    return {GET: get, SWAP: swap}, lookup, remove, sorted(hits), bracket, variants, sorted({r[2] for r in locs})


def outside(p, lookup, remove, hits):
    hashes = (H["PACKET"] / "linked-code.bin").read_bytes()
    require(digest(hashes) == HASHES, "independent 20-byte hash packet")
    raw = hashes[734:734+363]
    require(raw[108:113] == bytes.fromhex("ba14000000"), "hash key length")
    # Find all code-compatible helpers, allowing only the nested SipHash displacement.
    options = []
    for v in p.by_length[len(raw)]:
        data = read(p.text, v, len(raw))
        if raw[:117] == data[:117] and raw[121:] == data[121:]:
            options.append(v)
    sites = H["outside"](p, set(hits) | {lookup, remove})
    (q, parent), = [(q, f) for q, f, dst in sites if dst == remove]
    other = [r for r in sites if r[2] in hits]
    taken, = {r[2] for r in other}
    free, = set(hits) - {taken}
    require(len({r[1] for r in other}) == 2, "outside search users")
    direct, ops = G["N"]["disassemble"](p, parent)
    h, = set(direct).intersection(options)
    require(q-17 in direct[h] and ops[q-9] == ("mov", "rsi, r14") and
            ops[q-6] == ("mov", "rdx, rax") and ops[q-3] == ("mov", "rcx, r15"),
            "hash forwarded by removal adapter")
    shared = []
    for site, fn, dst in sites:
        if dst != lookup:
            continue
        direct, ops = G["N"]["disassemble"](p, fn)
        for via in direct[parent]:
            if via - site == 136 and direct[h]:
                require(ops[site-6] == ("mov", "rdi, r15") and ops[site-3] == ("mov", "rsi, r14") and
                        ops[via-6] == ("mov", "rsi, r15") and ops[via-3] == ("mov", "rdx, r14") and
                        ops[site+19] == ("movdqu", "xmm1, xmmword ptr [rax + 0xc]") and
                        ops[site+33] == ("movd", "xmm2, dword ptr [rax + 0x1c]"), "shared receiver, key and read")
                shared.append(dict(fn=fn, lookup=site, removal=via, hashes=direct[h]))
    require(len(shared) == 1 and min(options, key=lambda x: abs(lookup-x)) == h, "same hash from two callers")
    return h, free, dict(shared=shared, outside_users=other, removal=(q, parent), hash=h,
                         hash_choices=sorted(options), search=free, search_choices=hits)

def compare(args):
    p = S["Placement"](args.deps)
    p.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    compiled, lookup, remove, hits, bracket, variants, descriptors = templates(p, args)
    h, search, proof = outside(p, lookup, remove, hits)
    edges, _, _, sets, groups, _, _ = V["A"]["groups"](p, P["R"]["PATHS"])
    i = bisect_left(edges[P["ANCHOR"]], (remove,))
    left, right = edges[P["ANCHOR"]][i-1:i+1]
    require(left[2] == right[2] and left[1] != right[1], "bracket independent of removal")
    table = sets[groups[left[2]]]
    loc = table[P["MISSING"]]
    pairs = []
    for q, fn, pos in edges[P["MISSING"]]:
        if pos != loc or read(p.text, q-7, 3) != b"\x48\x8d\x3d":
            continue
        ops = G["N"]["disassemble"](p, fn)[1]
        if ops.get(q-7, ("",))[0] == "lea":
            pairs.append((q, fn, q + struct.unpack("<i", read(p.text, q-4, 4))[0]))
    message, = {r[2] for r in pairs}
    require(len({r[1] for r in pairs}) > 1, "outside literal pairs")
    predicted, alternatives, controls = {}, set(), []
    for v, key in [(lookup, GET), (remove, SWAP)]:
        obj, _, _, refs = compiled[key]
        links = []
        for ref in refs:
            j, k, a, s = ref
            opts = []
            if k == 4:
                hashing = v == lookup and j == refs[0][0]
                owner, t = p.resolve(obj, s)
                require(("4hash17h" if hashing else "4find17h") in owner.get_section(t["st_shndx"]).name,
                        "call roles")
                f = F["field"](ref, "callee", h if hashing else search, "outside")
                opts = proof["hash_choices"] if hashing else hits
            elif v == lookup and k == 2:
                f = F["field"](ref, "location", bracket[0][2], bracket)
                opts = descriptors
            else:
                f = V["link"](p, obj, ref, table, message, {})
                if f["role"] == "location":
                    tag = V["key_for"](p, obj, s)
                    opts = [t[tag] for t in sets.values() if tag in t]
                if f["role"] == "message":
                    _, opts = p.literal(*p.resolve(obj, s))
            links.append(f)
            alternatives.update((v, j, x) for x in opts if x != f["destination"])
        predicted[v] = links, []
    # Freeze the full plan above before evaluating caller displacements.
    for v, j, alt in sorted(alternatives):
        trial = struct.pack("<i", alt-v-j-4)
        require(trial != read(p.text, v+j, 4), "alternative destination")
        controls.append(dict(va=v, offset=j, other=alt, bytes=trial.hex()))
    for v, row in p.rows.items():
        code = compiled[row["source"]["body_sha256"]][2]
        native = read(p.text, v, len(code))
        row["original_equal"] = sum(a == b for a, b in zip(code, native, strict=True))
    inputs = dict(lock=V["LOCK"], baseline_sha256=P["REGISTRY"], hash_packet=HASHES, variants=variants,
                  locations=bracket, anchors=[left, right], literal_pairs=pairs, outside=proof, controls=controls)
    result = Z["X"]["score"](p, compiled, predicted, [], inputs)
    require(len(result["linked-code.bin"]) == 961, "two caller FDEs")
    for r in json.loads(result["linked-comparison.json"])["records"]:
        v = int(r["id"].rsplit("-", 1)[1], 16)
        raw = bytearray(result["linked-code.bin"][r["offset"]:r["offset"]+r["length"]])
        target = read(p.text, v, p.frames[v]-v)
        require(raw == target, "unmasked comparison")
        for i in range(len(raw)):
            raw[i] ^= 1
            require(raw != target, "one-bit corruption")
            raw[i] ^= 1
    print(S["TARGET"], "two caller FDEs,", len(controls), "alternates and 961 bit flips rejected")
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

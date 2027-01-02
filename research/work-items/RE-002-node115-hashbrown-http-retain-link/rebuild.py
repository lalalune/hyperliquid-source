"""Pair hashbrown retain transfers with independently archived Hyper idle cleanup methods."""
import argparse
import json
from pathlib import Path
import runpy
import struct

import capstone

PACKET = Path(__file__).resolve().parent
N = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-http-map-link/rebuild.py"))
H, P, Z, S, T, F, digest, fields, read, require = (
    N[k] for k in ("H", "P", "Z", "S", "T", "F", "digest", "fields", "read", "require")
)
W3 = N["W3"]
W4_VEC = "efdc96a9060287d1df986f0bef1282e55713d048dcf2ece75844dd23ba684a14"
W20_DROP = "7e24b5d0a7139e9aeee815858b38b6b829db04219675b7002ed18a085b381f3e"


def compatible(p, raw, layout):
    omit = {j+i for j, k, a, width in layout for i in range(width)}
    return sorted(v for v in p.by_length[len(raw)]
                  if all(i in omit or u == t for i, (u, t) in
                         enumerate(zip(raw, read(p.text, v, len(raw)), strict=True))))


def archival(p, registry, key, wave):
    aliases = {v: r for v, r in registry.items() if r["source"]["body_sha256"] == key}
    require(len(aliases) == 2, "duplicate helper family")
    raw, layout = H["archived"](next(iter(aliases.values())), wave)
    require(compatible(p, raw, layout) == sorted(aliases), "complete helper candidate set")
    for v, row in aliases.items():
        require(H["archived"](row, wave) == (raw, layout) and row["end"] == p.frames[v] == v+len(raw)
                and row["target_body_sha256"] == digest(read(p.text, v, len(raw))), "archived helper FDE")
    return aliases


def compare(args):
    p = S["Placement"](args.deps)
    p.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    src, records, prior = (W3 / "bodies.bin").read_bytes(), (W3 / "records.json").read_bytes(), args.registry.read_bytes()
    require(digest(src) == N["ARCHIVE"] and digest(records) == N["CENSUS"] and digest(prior) == P["REGISTRY"],
            "pinned census")
    require([digest((W3 / "w3_net_async" / f).read_bytes()) for f in ("Cargo.lock", "Cargo.toml", "src/main.rs")]
            == [N["LOCK"], N["MANIFEST"], N["MAIN"]], "Wave 3 harness")
    registry = {r["start"]: r for r in json.loads(prior)["windows"] if r["target"] == "node115"}
    p.rows = {}
    names = set()
    for w in json.loads(records)["records"]:
        if w["crate"] != "hashbrown" or w["size"] != 379 or "6retain17h" not in w["symbol"]:
            continue
        v = w["start"]
        row = registry[v]
        key = w["source_body_sha256"]
        layout = [(f["offset"], f["kind"], f["addend"], f["width"]) for f in w["relocations"]]
        require(layout == [(97, 4, -4, 4), (223, 4, -4, 4)] and
                w["end"] == row["end"] == p.frames[v] == v+379 and row["id"] == f"node115-zforks-w3-vendored-crates-{v:x}"
                and digest(src[w["source_offset"]:w["source_offset"]+379]) == key == row["source"]["body_sha256"]
                and row["target_body_sha256"] == w["target_body_sha256"], "Wave 3 source")
        names.add(w["symbol"])
        p.rows[v] = dict(row, alternate_id=row["id"])
    name, = names
    p.symbols, _ = T["objects"](sorted(args.deps.glob(N["BIN"]+"-*."+N["BIN"]+".*.rcgu.o")))
    obj, t = p.symbols[name]
    code, refs = obj.get_section(t["st_shndx"]).data(), fields(obj, t)
    require(len(code) == t["st_size"] == 379 and not t["st_value"] and
            [(j, k, a, 4) for j, k, a, s in refs] == layout and digest(code) == key and
            len(p.rows) == 2 and sorted(p.rows) == compatible(p, code, layout), "both callers")
    drops = archival(p, registry, W20_DROP, args.wave)
    vectors = archival(p, registry, W4_VEC, None)
    labels = {w["start"]: w["source_symbol"] for w in json.loads((args.wave / "windows.json").read_bytes())["records"]
              if w["start"] in drops}
    rejected = []
    for ref, options, size in zip(refs, (drops, vectors), (305, 330), strict=True):
        owner, fn = p.resolve(obj, ref[3])
        body = owner.get_section(fn["st_shndx"]).data()
        label = fn.name.split("17h", 1)[0]
        require(all(label in labels.get(v, row["label"]) for v, row in options.items()) and len(body) == size and
                not compatible(p, body, [(j, k, a, 4) for j, k, a, s in fields(owner, fn)]), "distinct nested body")
        rejected.append(dict(source=digest(body), name=T["report_name"](fn.name), length=len(body)))
    require("hyper..client..pool..Idle" in refs[0][3].name and "Vec" in refs[1][3].name, "idle vector tuple")
    # Tie each tuple cleanup to one Vec::retain using two repeated direct
    # calls to a shared child. This excludes both measured map bodies.
    children = {}
    for v in sorted({*drops, *vectors}):
        direct, _ = P["G"]["N"]["disassemble"](p, v)
        children[v] = {dst: sites for dst, sites in direct.items() if len(sites) == 2 and dst in p.frames}
    pairs = [(drop, vec, child) for drop in drops for vec in vectors for child in children[drop]
             if child in children[vec] and child not in p.rows]
    require(len(pairs) == 2 and len({r[2] for r in pairs}) == 2, "one shared helper per family")
    sites = H["outside"](p, set(p.rows))
    controls, supports, predicted = [], {}, {}
    for v, row in sorted(p.rows.items()):
        (q, parent), = [(q, fn) for q, fn, dst in sites if dst == v]
        direct, ops = P["G"]["N"]["disassemble"](p, parent)
        now, = [dst for dst, qs in direct.items() if q-29 in qs]
        require("8Timespec3now" in registry[now]["label"] and p.frames[parent]-parent == 1563 and
                ops[q-34] == ("mov", "edi, 1") and ops[q-15] == ("lea", "rdi, [r12 + 0x58]") and
                ops[q-10] == ("lea", "rsi, [rsp + 0x10]") and ops[q-5] == ("lea", "rdx, [rsp + 0x48]"),
                "outside monotonic time and idle table arguments")
        def closest(options):
            address, = {min(options, key=lambda x: abs(x-site)) for site in (v, parent)}
            return address
        drop, vec = closest(drops), closest(vectors)
        child, = [c for d, t0, c in pairs if (drop, vec) == (d, t0)]
        supports[v] = dict(parent=parent, now=now, site=q, child=child, drop=drop, retain=vec)
        links = []
        for ref, options, addr in zip(refs, (drops, vectors), (drop, vec), strict=True):
            links.append(F["field"](ref, "callee", addr, options[addr]["id"]))
            other, = set(options)-{addr}
            controls.append(dict(start=v, offset=ref[0], other=other))
        predicted[v] = links, []
    require({r["child"] for r in supports.values()} == {c for _, _, c in pairs}, "both separate families")
    for entry in controls:
        j, v = entry["offset"], entry["start"]
        trial = struct.pack("<i", entry["other"]-v-j-4)
        require(trial != read(p.text, v+j, 4), "wrong sibling")
        entry["encoded"] = trial.hex()
    for v, row in p.rows.items():
        row["original_equal"] = sum(a == b for a, b in zip(code, read(p.text, v, len(code)), strict=True))
    inputs = dict(lock=N["LOCK"], baseline_sha256=P["REGISTRY"], census=N["CENSUS"], archive=N["ARCHIVE"],
                  vec=W4_VEC, drop=W20_DROP, children=children, pairs=pairs, callers=supports,
                  rejected_nested=rejected, controls=controls)
    result = Z["X"]["score"](p, {key: (obj, t, code, refs)}, predicted, [], inputs)
    linked = result["linked-code.bin"]
    require(len(linked) == 758 and len(controls) == 4, "both retain calls")
    for row in json.loads(result["linked-comparison.json"])["records"]:
        v = int(row["id"].rsplit("-", 1)[1], 16)
        code = bytearray(linked[row["offset"]:row["offset"]+row["length"]])
        native = read(p.text, v, p.frames[v]-v)
        require(code == native, "unmasked FDE")
        for j in range(len(code)):
            code[j] ^= 1
            require(code != native, "bit mutation")
            code[j] ^= 1
    print(S["TARGET"], "2 FDEs, 4 transfers,", len(controls), "wrong destinations and 758 bit flips rejected")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry", type=Path)
    parser.add_argument("deps", type=Path)
    parser.add_argument("wave", type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in compare(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift " + name)
        print(f"{digest(data)}  {name}")

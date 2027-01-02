"""Place four bucket lookups with source-site correspondence across public releases."""
from bisect import bisect_left
from pathlib import Path
import argparse
import json
import runpy
import struct
import tarfile

import capstone

PACKET = Path(__file__).resolve().parent
H = runpy.run_path(str(PACKET.parent / "RE-002-node115-indexmap-hash-calls-link/rebuild.py"))
P, V, Z, S, T, F, digest, fields, require, read = (
    H[k] for k in ("P", "V", "Z", "S", "T", "F", "digest", "fields", "require", "read")
)
R = P["R"]
LOCK = "773d9e9e4cb6fb2258d034443b861b17a67621d65f01142808f3cf059324d43d"
RUST = "2c6f99d8c498adbee50c2889ff0207eb1e36a6107ed51ebc9a81217ac1bd5820"
MANIFEST = "5b9047301376c9ebfaa3b77d150f2a625298a71ccbee4bbab0753e485169ed17"
CRATES = {
    "indexmap-2.5.0": "68b900aa2f7301e21c36462b170ee99994de34dff39a4a6a528e80e7376d07e5",
    "hashbrown-0.14.5": "e5274423e17b7c9fc20b6e7e208532f9b19825d82dfd615708b70edd83df41f1",
    "hashbrown-0.15.2": "bf151400ff0baff5465007dd2f3e717f3fe502074ca563069ce3a6629d07b289",
}


def correspondence(p, args):
    versions, _ = V["versions"](p, args)
    checksums = dict(CRATES)
    checksums["indexmap-2.10.0"] = versions["2.10.0"]["sha256"]
    source = {}
    for crate, expected in checksums.items():
        file = "/src/map/core.rs" if crate.startswith("indexmap") else "/src/raw/mod.rs"
        cache = args.archives if crate == "indexmap-2.10.0" else args.cache
        archive = cache / (crate + ".crate")
        require(digest(archive.read_bytes()) == expected, "archive " + crate)
        with tarfile.open(archive, "r:gz") as tar:
            source[crate] = tar.extractfile(crate + file).read().splitlines()
    changes = {}
    proof = []
    for older, newer, line, col in [
        ("indexmap-2.5.0", "indexmap-2.10.0", 45, 35),
        ("hashbrown-0.14.5", "hashbrown-0.15.2", 182, 9),
        ("hashbrown-0.14.5", "hashbrown-0.15.2", 183, 9),
        ("hashbrown-0.14.5", "hashbrown-0.15.2", 2190, 29),
    ]:
        original = source[older][line-1]
        # Both search routines contain identical index arithmetic.
        # Include context through the return variant when necessary.
        n = 4 if source[older].count(original) > 1 else 1
        excerpt = source[older][line-1:line-1+n]
        def occurrences(lines):
            return [i+1 for i in range(len(lines)) if lines[i:i+n] == excerpt]
        new_line, = occurrences(source[newer])
        require(occurrences(source[older]) == [line] and len(original) >= col, "unambiguous expression")
        file = "src/map/core.rs" if older.startswith("indexmap") else "src/raw/mod.rs"
        part = R["CORE"] if older.startswith("indexmap") else R["RAW"]
        changes[("/" + older + "/" + file).encode(), line, col] = (part, new_line, col)
        proof.append(dict(old=older, new=newer, line=line, new_line=new_line, col=col, lines=n, sha256=digest(b"\n".join(excerpt))))
    return changes, dict(crates=checksums, sites=proof)


def sources(p, args):
    harness = PACKET / "harness"
    reg = args.registry.read_bytes()
    require(digest(reg) == P["REGISTRY"] and digest((harness / "Cargo.lock").read_bytes()) == LOCK and
            digest((harness / "Cargo.toml").read_bytes()) == MANIFEST and
            digest((harness / "src/main.rs").read_bytes()) == RUST, "source inputs")
    p.rows, p.got_options, layout = {}, {}, {}
    for row in json.loads(reg)["windows"]:
        if row["target"] != "node115" or row["start"] not in (0x26f5ae0, 0x3ed2380, 0x3ed26e0, 0x3ed64a0):
            continue
        v = row["start"]
        body, refs = H["archived"](row, None)
        key = digest(body)
        require(row["end"] == p.frames[v] == v + len(body) and len(refs) == 8, "complete extent")
        layout[key] = refs
        p.rows[v] = dict(row, alternate_id=row["id"])
    prefixes = {f.name.split(".")[0] for f in sorted(args.deps.glob("hl_w20_vd_binc-*.hl_w20_vd_libc-*.rcgu.o"))
                if V["CORE"] in f.read_bytes()}
    prefix, = prefixes
    files = sorted(f for f in sorted(args.deps.glob(prefix + ".*.rcgu.o"))
                   if f.name.split(".")[1].startswith(("hl_w20_vd_libc", "core-", "alloc-")))
    files += sorted(args.probe.glob("map_buckets-*.map_buckets.*.rcgu.o"))
    p.symbols, _ = T["objects"](files)
    compiled = {}
    for name, (obj, sym) in sorted(p.symbols.items()):
        if sym["st_info"]["type"] != "STT_FUNC" or "IndexMapCore" not in name:
            continue
        raw = obj.get_section(sym["st_shndx"]).data()
        key = digest(raw)
        if key not in layout:
            continue
        refs = fields(obj, sym)
        require(("map_buckets" in obj.filename) == (len(raw) == 290) and
                sym["st_size"] == len(raw) and not sym["st_value"] and
                [(j, k, a, 4) for j, k, a, s in refs] == layout[key] and
                all(raw[j:j+4] == bytes(4) and a == -4 for j, k, a, s in refs), "same source bytes and fields")
        compiled.setdefault(key, (obj, sym, raw, refs))
    require(len(p.rows) == len(compiled) == 4, "all four lookups")
    return compiled

def compare(args):
    p = S["Placement"](args.deps)
    p.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    shifts, proof = correspondence(p, args)
    compiled = sources(p, args)
    edges, _, _, tables, groups, _, _ = V["A"]["groups"](p, R["PATHS"])
    anchors = sorted(edges[P["ANCHOR"]])
    predicted, evidence, alternatives = {}, {}, []
    for v, row in sorted(p.rows.items()):
        obj, t, body, refs = compiled[row["source"]["body_sha256"]]
        i = bisect_left(anchors, (v,))
        before, after = anchors[i-1:i+1]
        require(before[1] != after[1] and before[2] == after[2], "independent search locations agree")
        root = groups[before[2]]
        table = tables[root]
        links, sites = [], []
        for ref in refs:
            j, k, a, s = ref
            if k == 9:
                links.append(V["link"](p, obj, ref, table, None, {}))
                continue
            require(k == 2, "source location relocation")
            if len(body) == 290:
                path, l, c = S["R"]["source_location"](*p.resolve(obj, s))
                key, = [key for key in shifts if path.endswith(key[0]) and key[1:] == (l, c)]
                newer = shifts[key]
                detail = dict(compiled=R["display"](key), corresponding=R["display"](newer))
            else:
                newer = V["key_for"](p, obj, s)
                detail = dict(compiled=R["display"](newer))
            sites.append(newer)
            links.append(F["field"](ref, "location", table[newer], detail))
            choices = {other[newer] for other in tables.values() if newer in other}
            if newer == P["ANCHOR"]:
                choices.add(table[R["RAW"], 1677, 29])
            alternatives.extend((v, j, a, x) for x in sorted(choices - {table[newer]}))
        require(set(sites) == set(shifts.values()), "all four distinct expressions")
        evidence[v] = dict(before=before, after=after, group=root)
        predicted[v] = links, []
    checks = []
    for v, j, a, alt in alternatives:
        raw = struct.pack("<i", alt+a-v-j)
        require(raw != read(p.text, v+j, 4), "different location")
        checks.append(dict(va=v, offset=j, other=alt, encoded=raw.hex()))
    for v, row in p.rows.items():
        raw = compiled[row["source"]["body_sha256"]][2]
        target = read(p.text, v, p.frames[v]-v)
        row["original_equal"] = sum(a == b for a, b in zip(raw, target, strict=True))
    inputs = dict(lock=LOCK, rust=RUST, recent_lock=V["LOCK"], baseline_sha256=P["REGISTRY"],
                  correspondence=proof, brackets=evidence, controls=checks)
    result = Z["X"]["score"](p, compiled, predicted, [], inputs)
    records = json.loads(result["linked-comparison.json"])["records"]
    require(len(records) == 4 and len(result["linked-code.bin"]) == 1198, "full lookups")
    for rec in records:
        v = int(rec["id"].rsplit("-", 1)[1], 16)
        raw = bytearray(result["linked-code.bin"][rec["offset"]:rec["offset"]+rec["length"]])
        native = read(p.text, v, p.frames[v]-v)
        require(raw == native, "all bytes")
        for i in range(len(raw)):
            raw[i] ^= 1
            require(raw != native, "single bit")
            raw[i] ^= 1
    print(S["TARGET"], "4 FDEs, 1198 bytes,", len(checks), "alternate locations and 1198 bit flips rejected")
    return result

if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry",type=Path)
    parser.add_argument("vd",type=Path)
    parser.add_argument("new",type=Path)
    parser.add_argument("archives",type=Path)
    parser.add_argument("deps",type=Path)
    parser.add_argument("probe",type=Path)
    parser.add_argument("cache",type=Path)
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")

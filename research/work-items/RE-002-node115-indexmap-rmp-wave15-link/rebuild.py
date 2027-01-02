"""Rebuild Wave 15 IndexMap insertion wrappers and select their tail calls."""
import argparse
import json
from pathlib import Path
import runpy
import struct

PACKET = Path(__file__).resolve().parent
K = runpy.run_path(str(PACKET.parent / "RE-002-node115-indexmap-wave21-core-link/rebuild.py"))
W, Q, J, R, S, T, F, digest, fields, read, require = (
    K[k] for k in ("W", "Q", "J", "R", "S", "T", "F", "digest", "fields", "read", "require")
)
BASE = "7f428a7edbda5d8fe3f940cf3f64d025338df61ff36ea4a7a51479a14f04eb57"
WAVE = PACKET.parent / "RE-002-node115-rmp-serde-std-visitors-census"
CENSUS = "1e8f11e3fe20d17cf4a21a7bd8214fd39dfdaf8943b1340e1983dce49d1eb68b"
ARCHIVE = "7ec8e8276a9118faa5528b72d024db5ef270fbfc02b47cdb50534e5e3288f961"
LOCK = "70ecaf6fe0f3c338f5ef759a23df4051cd88a0c8239c1fb956001dc39bb93e3f"
LANE = "w15"
PROG = "hl_node115_rmp_stdv"
O = runpy.run_path(str(PACKET.parent / "RE-002-node115-indexmap-wave21-unique-link/rebuild.py"))
M = O["M"]


def source(p, args):
    baseline = args.registry.read_bytes()
    census = (WAVE / "census.json").read_bytes()
    archive = (WAVE / "bodies.bin").read_bytes()
    require((digest(baseline), digest(census), digest(archive), digest((WAVE / "harness/Cargo.lock").read_bytes()))
            == (BASE, CENSUS, ARCHIVE, LOCK), "original registry, census, compiler bytes and public harness")
    reg = {r["start"]: r for r in json.loads(baseline)["windows"] if r["target"] == "node115"}
    p.md = W["capstone"].Cs(W["capstone"].CS_ARCH_X86, W["capstone"].CS_MODE_64)
    p.rows, p.got_options = {}, {}
    W["A"]["imports"](p)
    data = args.build / LANE / W["I"]["DEPS"]
    prefixes = (PROG, "core-", "alloc-", "indexmap-", "hashbrown-", "serde_json-", "foldhash-")
    paths = sorted(f for f in sorted(data.glob(PROG+"_bin-*.rcgu.o")) if f.name.split(".")[1].startswith(prefixes)
                   and f.read_bytes()[:4] == b"\x7fELF")
    p.symbols, _ = T["objects"](paths)
    names = {T["report_name"](name): (o, t) for name, (o, t) in p.symbols.items() if t["st_info"]["type"] == "STT_FUNC"}
    compiled, excluded = {}, []
    for w in json.loads(census)["windows"]:
        if w["crate"] != "indexmap":
            continue
        v, n, key = w["start"], w["bytes"], w["source_body_sha256"]
        r = reg[v]
        require(r["id"] == w["id"] and r["end"] == w["end"] == p.frames[v] == v+n and
                r["target_body_sha256"] == digest(read(p.text, v, n)), "target FDE")
        if r["source"]["body_sha256"] == r["target_body_sha256"]:
            excluded.append(v)
            continue
        obj, t = names[w["source_symbol"]]
        code = obj.get_section(t["st_shndx"]).data()
        off = w["source_body_offset"]
        require(digest(code) == key == r["source"]["body_sha256"] and code == archive[off:off+n] and
                t["st_size"] == n and not t["st_value"], "original unlinked function")
        refs = fields(obj, t)
        layout = [(q["offset"], q["type"], q["addend"], q["width"]) for q in w["relocations"]]
        require(layout == [(j, k, a, 4) for j, k, a, _ in refs] and
                all(code[j:j+4] == bytes(4) for j, k, a, _ in refs) and v in J["compatible"](p, code, layout),
                "original relocation layout")
        compiled[key] = obj, t, code, refs
        p.rows[v] = dict(r, alternate_id=r["id"], original_equal=w["raw_equal_bytes"])
    p.omit = set(p.rows)
    facts = dict(baseline_sha256=BASE, census=CENSUS, archive=ARCHIVE, lock=LOCK, prior_substitutions=[],
                 excluded=excluded)
    return compiled, facts

def candidates(p, hashes, facts):
    runs, _ = K["outside_runs"](p, O["reserve_roles"]())
    run = runs[0]
    cores = set(run["events"])
    for v in p.frames:
        if min(cores) < v < max(cores) and v not in cores and v not in p.rows:
            direct = p.inspect(v)[0]
            if tuple(dst for j, dst in direct[:2]) == run["reserves"]:
                cores.add(v)
    require(len(cores) == 33, "all direct reserve pairs")
    used = Q["H"]["outside"](p, cores)
    open_entries = sorted(cores-{t for site, fn, t in used})
    sites = []
    # Scan outside siblings of the same FDE length. Verify a matching
    # direct hash transfer and tail jump into the same insertion run.
    for fn in sorted(p.by_length[382]):
        if fn in p.rows:
            continue
        ins = list(p.md.disasm(read(p.text, fn, 382), fn))
        if ins[-1].mnemonic != "jmp" or not ins[-1].op_str.startswith("0x"):
            continue
        dst = int(ins[-1].op_str, 16)
        if dst not in open_entries:
            continue
        matches = [(j, t) for j, t in p.inspect(fn)[0] if t in hashes]
        if matches:
            sites.append(dict(caller=fn, hash=matches[0], core=dst))
    sibling, = sites
    open_entries.remove(sibling["core"])
    facts.update(outside=used, sibling=sibling, run=run, cores=sorted(cores), candidates=open_entries)
    return sibling["hash"][1], open_entries


def compare(args):
    p = S["Placement"](args.build)
    compiled, facts = source(p, args)
    require(len(p.rows) == 7 and not facts["excluded"], "seven Wave 15 map wrappers")
    (key, (obj, sym, code, refs)), = compiled.items()
    require(len(refs) == 4 and len(code) == 382 and code[-5] == 0xe9, "two vectors, hash and tail call")
    vectors = [M["vector"](p, obj, ref) for ref in refs[:2]]
    _, _, hashes = p.function(obj, refs[2][3])
    hash_address, entries = candidates(p, hashes, facts)
    core, target = p.resolve(obj, refs[3][3])
    sec = core.get_section(target["st_shndx"])
    require("IndexMapCore" in sec.name and len(sec.data()) == 1044 and not J["compatible"](
            p, sec.data(), [(j, k, a, 4) for j, k, a, _ in fields(core, target)]), "different compiler helper")
    facts.update(helper=digest(sec.data()), hashes=sorted(hashes), trials={})
    predicted, controls, selected = {}, set(), set()
    for v, r in sorted(p.rows.items()):
        h = F["field"](refs[2], "hash", hash_address, p.frames[hash_address]-hash_address)
        h["basis"] = "sibling"
        controls.update((v, h["offset"], d) for d in hashes if d != hash_address)
        trial = bytearray(code)
        for f in vectors+[h]:
            j = f["offset"]
            struct.pack_into("<i", trial, j, f["destination"]+f["addend"]-v-j)
        j, k, a, s = refs[3]
        require((j, k, a) == (378, 4, -4), "PLT32 tail")
        attempts = {}
        for addr in entries:
            struct.pack_into("<i", trial, j, addr+a-v-j)
            attempts[addr] = digest(trial)
        facts["trials"][v] = attempts
        dst, = [addr for addr, sha in attempts.items() if sha == r["target_body_sha256"]]
        selected.add(dst)
        f = F["field"](refs[3], "tail", dst, p.frames[dst]-dst)
        f["basis"] = "whole digest"
        controls.update((v, j, d) for d in entries if d != dst)
        predicted[v] = vectors+[h, f], []
    require(len(selected) == 7, "distinct tails")
    return Q["finish"](p, compiled, predicted, facts, controls)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry", type=Path)
    parser.add_argument("build", type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in compare(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift " + name)
        print(f"{digest(data)}  {name}")

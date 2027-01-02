"""Link Wave 18 table calls and three independently compiled array hash variants."""
import argparse
import json
from pathlib import Path
import runpy
import struct

import capstone

PACKET = Path(__file__).resolve().parent
L = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-log4rs-map-link/rebuild.py"))
Q, J, A, R, B, S, T, F, digest, fields, read, require = (
    L[k] for k in ("Q", "J", "A", "R", "B", "S", "T", "F", "digest", "fields", "read", "require")
)
W18 = PACKET.parent / "RE-002-node115-revm-alloy-wave18-census"
BIN = "hl_node115_revm_w18_bin"
PRIOR = "501ba1f3b268e61a3487461018485b858ad19c9a0345588bd7c3bbbb3267e2c4"
CENSUS = "df785fc8764955987133ae83b1817838a1933d2d640e14fd69030b0a241640f7"
ARCHIVE = "ab486b934ef5b1bc1f51a0f11e826719f323fe80312e0e5305957f6bad960d7d"
LOCK = "f3690ea0fbb75c66db8f047a8ba7b8f23ac7edf1cc4d0189e752cb16e8511b39"
LIB = "a0b9ad343b35f83abffc0003a9c4a7cbb30fcb20e0f78478c89cc933a8082f34"
PROBE = "1d26e7fd18783e4ce45229eba9796bcafd78767362e05db10a5c4732fe3293ff"
U64 = "5cfc68f618ff97be6bdec987171b6fc0d3f2af07fdefcafd0a78da68fecd36fc"


def prepare(p, args):
    data = args.registry.read_bytes()
    census, archive = (W18 / "census.json").read_bytes(), (W18 / "bodies.bin").read_bytes()
    require((digest(data), digest(census), digest(archive)) == (PRIOR, CENSUS, ARCHIVE), "pinned originals")
    require(digest((PACKET / "array_probe.rs").read_bytes()) == PROBE and
            digest((W18 / "harness/Cargo.lock").read_bytes()) == LOCK and
            digest((W18 / "harness/lib_revm/src/lib.rs").read_bytes()) == LIB, "pinned sources")
    registry = {r["start"]: r for r in json.loads(data)["windows"] if r["target"] == "node115"}
    prefixes = ("hl_node115_revm_w18_lib-", "core-", "alloc-", "hashbrown-", "foldhash-")
    paths = [f for f in sorted((args.build / "build/x86_64-unknown-linux-gnu/release/deps").glob(BIN+"-*.rcgu.o"))
             if f.name.split(".")[1].startswith(prefixes)]
    p.symbols, _ = T["objects"](paths)
    p.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    p.rows, p.got_options, compiled = {}, {}, {}
    for w in json.loads(census)["windows"]:
        key = w["source_body_sha256"]
        if w["crate"] != "hashbrown" and key != U64:
            continue
        v, n, i = w["start"], w["bytes"], w["source_body_offset"]
        r = registry[v]
        obj, t = p.symbols[w["source_symbol"]]
        raw = obj.get_section(t["st_shndx"]).data()
        require(w["id"] == r["id"] and r["end"] == w["end"] == p.frames[v] == v+n and
                n == len(raw) == t["st_size"] and not t["st_value"] and raw == archive[i:i+n] and
                digest(raw) == key == r["source"]["body_sha256"] != r["target_body_sha256"], "Wave 18 source")
        refs = fields(obj, t)
        layout = [(f["offset"], f["type"], f["addend"], f["width"]) for f in w["relocations"]]
        require(layout == [(j, k, a, 4) for j, k, a, s in refs] and
                all(raw[j:j+4] == bytes(4) and a == -4 for j, k, a, s in refs), "compiler operands")
        compiled[key] = obj, t, raw, refs
        p.rows[v] = dict(r, alternate_id=r["id"], original_equal=w["raw_equal_bytes"])
    require(len(p.rows) == 7 and len(compiled) == 3, "three tables and four core hashes")
    arrays, new = {}, {}
    probes, _ = T["objects"]([args.build / "array.o"])
    for name, (obj, t) in probes.items():
        if not name.startswith("_ZN4core5array69") or "hash..Hash" not in name:
            continue
        code = obj.get_section(t["st_shndx"]).data()
        key, refs = digest(code), fields(obj, t)
        (j, k, a, s), = refs
        require(t["st_size"] == len(code) == 127 and not t["st_value"] and (j, k, a) == (117, 9, -4)
                and "foldhash15hash_bytes_long" in s.name and code[j:j+4] == bytes(4), "array hash body")
        count, width = code[38], code[108]
        require(code[49] == count and (count, width) in {(4, 32), (20, 20), (32, 32)}, "length prefix and bytes")
        options = J["compatible"](p, code, [(j, k, a, 4)])
        arrays[count] = dict(length=count, width=width, candidates=options, source=key, symbol=name)
        if count == 4:
            require(key == U64 and compiled[key][2] == code and sorted(v for v, row in p.rows.items()
                    if row["source"]["body_sha256"] == key) == options, "independent u64 reproduction")
            continue
        compiled[key] = obj, t, code, refs
        for v in options:
            require(not any(v < r["end"] and r["start"] < v+127 for r in registry.values()) and
                    v not in p.rows, "no prior overlap")
            native = read(p.text, v, 127)
            ident = f"node115-core-array-hash-{v:x}"
            p.rows[v] = dict(id=ident, alternate_id=ident, dependency="rust-core", start=v, end=v+127,
                             target_body_sha256=digest(native), source=dict(body_sha256=key),
                             original_equal=sum(x == y for x, y in zip(code, native, strict=True)))
            new[ident] = dict(start=v, end=v+127, symbol=name, dependency="rust-core", component="foundation",
                              length=127, unlinked_sha256=key, target_body_sha256=digest(native),
                              input=f"[u8; {count}]", hasher="foldhash 0.2.0 fast::FoldHasher")
    require(set(arrays) == {4, 20, 32} and len(new) == 4 and len(p.rows) == 11, "all independent candidates")
    slot, seed = B["seed"](p)
    p.omit = set(p.rows)
    panic = A["panic"](p, compiled)
    evidence = dict(baseline_sha256=PRIOR, census=CENSUS, archive=ARCHIVE, probe=PROBE, lock=LOCK, seed=seed,
                    arrays=arrays, new=new, panic=panic, prior_substitutions=[])
    return compiled, evidence


def compare(args):
    p = S["Placement"](args.build)
    compiled, facts = prepare(p, args)
    options = {v for info in facts["arrays"].values() for v in info["candidates"]}
    wide = options-set(facts["arrays"][20]["candidates"])
    outside = Q["H"]["outside"](p, options)
    require(options == {dst for _, _, dst in outside}, "independent outside callers for all eight arrays")
    facts["callers"] = sorted(outside)
    alternatives, predicted = set(), {}
    for v, row in sorted(p.rows.items()):
        obj, t, code, refs = compiled[row["source"]["body_sha256"]]
        links = []
        for ref in refs:
            j, k, a, s = ref
            choices = []
            if s.name in p.imports or "panicking" in s.name:
                f = R["static_link"](p, obj, ref, {})
            elif s.name == facts["seed"]["static"]:
                f = F["field"](ref, "seed", facts["seed"]["slot"], facts["seed"]["storage"])
            elif k == 9:
                _, fn, hits = p.function(obj, s)
                dst, = hits
                require("foldhash15hash_bytes_long" in s.name and fn["st_size"] == 563, "foldhash long helper")
                f = F["field"](ref, "GOT", p.slot_for(dst), dst)
                choices = [facts["seed"]["slot"]]
            else:
                x, y = p.resolve(obj, s)
                sec = x.get_section(y["st_shndx"])
                if sec.name.startswith(".text."):
                    _, _, hits = p.function(obj, s)
                    if len(sec.data()) == 127:
                        require(set(hits) == set(facts["arrays"][4]["candidates"]), "original u64 candidate set")
                        choices = options
                        addr = min(wide, key=lambda q: abs(q-v))
                        f = F["field"](ref, "array", addr, dict(byte_width=32, original=sorted(hits)))
                    else:
                        choices = hits
                        addr = min(hits, key=lambda q: abs(q-v))
                        f = F["field"](ref, "helper", addr, sorted(choices))
                    f["basis"] = "nearest"
                elif sec.name.startswith(".data.rel.ro"):
                    f = F["field"](ref, "location", facts["panic"]["descriptor"], facts["panic"]["path"])
                else:
                    data, choices = p.literal(x, y)
                    require(data == R["OVERFLOW"], "capacity panic")
                    f = F["field"](ref, "message", facts["panic"]["literal"], data.decode())
            alternatives.update((v, j, q) for q in choices if q != f["destination"])
            links.append(f)
        predicted[v] = links, []
    return Q["finish"](p, compiled, predicted, facts, alternatives)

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

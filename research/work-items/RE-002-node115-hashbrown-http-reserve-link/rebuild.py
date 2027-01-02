"""Resolve both raw-table reserve bodies from the same HTTP object cohort."""
import argparse
import json
from pathlib import Path
import runpy
import struct

PACKET = Path(__file__).resolve().parent
N = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-http-map-link/rebuild.py"))
A = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-alloy-link/rebuild.py"))
R, P, Z, S, T, F, digest, fields, read, require = (A["R"], *(N[k] for k in
    ("P", "Z", "S", "T", "F", "digest", "fields", "read", "require")))
W3 = N["W3"]
RESERVE = "4bbed6197e3e46eed87e0ef2b4fec1274402d82982e28d77f914470470a65c66"


def compare(args):
    p = S["Placement"](args.deps)
    src, records, prior = (W3 / "bodies.bin").read_bytes(), (W3 / "records.json").read_bytes(), args.registry.read_bytes()
    require(digest(src) == N["ARCHIVE"] and digest(records) == N["CENSUS"] and digest(prior) == P["REGISTRY"],
            "pinned census")
    require([digest((W3 / "w3_net_async" / f).read_bytes()) for f in ("Cargo.lock", "Cargo.toml", "src/main.rs")]
            == [N["LOCK"], N["MANIFEST"], N["MAIN"]], "Wave 3 harness")
    registry = {r["start"]: r for r in json.loads(prior)["windows"] if r["target"] == "node115"}
    p.alloc_error, = [v for v, r in registry.items() if r["label"] == "alloc::alloc::handle_alloc_error"]
    row = registry[p.alloc_error]
    require(p.frames[p.alloc_error] == p.alloc_error+19 == row["end"] and
            row["source"]["body_sha256"] == row["target_body_sha256"] == digest(read(p.text, p.alloc_error, 19)),
            "registered allocation wrapper")
    p.rows, p.got_options = {}, {}
    p.omit = {r["start"] for r in json.loads(records)["records"] if r["crate"] == "hashbrown"}
    layouts = set()
    for w in json.loads(records)["records"]:
        if w["source_body_sha256"] != RESERVE:
            continue
        v, start = w["start"], w["source_offset"]
        row = registry[v]
        require(w["end"] == p.frames[v] == row["end"] == v+1477 and row["source"]["body_sha256"] ==
                digest(src[start:start+1477]) == RESERVE and w["target_body_sha256"] == row["target_body_sha256"] and
                row["id"] == f"node115-zforks-w3-vendored-crates-{v:x}", "historical full FDE")
        layouts.add(tuple((f["offset"], f["kind"], f["addend"], f["width"]) for f in w["relocations"]))
        p.rows[v] = dict(row, alternate_id=row["id"])
    layout, = layouts
    paths = sorted(f for f in sorted(args.deps.glob(N["BIN"]+"-*.rcgu.o"))
                   if f.name.split(".")[1].startswith(("hashbrown-", "http-", "core-", "alloc-")))
    p.symbols, _ = T["objects"](paths)
    matches = []
    for name, (obj, t) in sorted(p.symbols.items()):
        if "14reserve_rehash" not in name or t["st_info"]["type"] != "STT_FUNC":
            continue
        raw = obj.get_section(t["st_shndx"]).data()
        if digest(raw) != RESERVE:
            continue
        refs = fields(obj, t)
        require(not t["st_value"] and t["st_size"] == len(raw) == 1477 and
                tuple((j, k, a, 4) for j, k, a, s in refs) == layout and
                all(raw[j:j+4] == bytes(4) and a == -4 for j, k, a, s in refs), "compiler fields")
        require(set(p.function(obj, t)[2]) == set(p.rows), "all equal-length FDE candidates")
        matches.append((obj, t, raw, refs))
    require(len(p.rows) == len(matches) == 2 and len({o.filename for o, _, _, _ in matches}) == 2,
            "two HTTP compiler objects and FDEs")
    allocator = A["imports"](p)
    panic = A["panic"](p, {i: x for i, x in enumerate(matches)})
    possible = []
    controls, alternatives = [], set()
    for obj, t, code, refs in matches:
        links = []
        for ref in refs:
            j, k, a, s = ref
            if k == 9:
                f = R["static_link"](p, obj, ref, {})
                opts = [p.imports["_rjem_calloc"]]
                if "handle_alloc_error" in s.name:
                    opts += [p.slot_for(x) for x in p.function(obj, s)[2]]
            else:
                x, y = p.resolve(obj, s)
                if x.get_section(y["st_shndx"]).name.startswith(".data.rel.ro"):
                    f = F["field"](ref, "descriptor", panic["descriptor"], panic["path"])
                    opts = []
                else:
                    data, opts = p.literal(x, y)
                    if data == R["OVERFLOW"]:
                        require(len(opts) == 7 and panic["literal"] in opts, "outside overflow literal")
                        f = F["field"](ref, "message", panic["literal"], data.decode())
                    else:
                        require(data == b"\x80"*16, "empty control group")
                        addr, = opts
                        f = F["field"](ref, "literal", addr, data.hex())
            links.append(f)
            alternatives.update((j, dst) for dst in opts if dst != f["destination"])
        possible.append(links)
    first, second = possible
    require(first == second and len(first) == 10, "both compiler objects predict identical fields")
    predicted = {v: (first, []) for v in sorted(p.rows)}
    for v in sorted(p.rows):
        for j, dst in sorted(alternatives):
            value = struct.pack("<i", dst-v-j-4)
            require(value != read(p.text, v+j, 4), "incorrect destination")
            controls.append(dict(va=v, offset=j, other=dst, encoded=value.hex()))
        p.rows[v]["original_equal"] = sum(a == b for a, b in zip(code, read(p.text, v, len(code)), strict=True))
    inputs = dict(lock=N["LOCK"], baseline_sha256=P["REGISTRY"], original=N["CENSUS"], archive=N["ARCHIVE"],
                  compiler=[dict(member=o.filename, symbol=T["report_name"](t.name)) for o, t, _, _ in matches],
                  allocator=allocator, panic=panic, controls=controls)
    result = Z["X"]["score"](p, {RESERVE: matches[0]}, predicted, [], inputs)
    linked = result["linked-code.bin"]
    require(len(linked) == 2954, "two full reserves")
    for row in json.loads(result["linked-comparison.json"])["records"]:
        v = int(row["id"].rsplit("-", 1)[1], 16)
        code = bytearray(linked[row["offset"]:row["offset"]+row["length"]])
        native = read(p.text, v, p.frames[v]-v)
        require(code == native, "unmasked FDE")
        for j in range(len(code)):
            code[j] ^= 1
            require(code != native, "bit mutation")
            code[j] ^= 1
    print(S["TARGET"], "2 FDEs, 20 transfers,", len(controls), "wrong destinations and 2954 bit flips rejected")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry", type=Path)
    parser.add_argument("deps", type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in compare(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift " + name)
        print(f"{digest(data)}  {name}")

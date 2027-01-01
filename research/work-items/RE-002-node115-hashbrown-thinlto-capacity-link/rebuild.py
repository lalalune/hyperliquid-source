"""Resolve two ThinLTO waves of raw table clones, capacity and cleanup."""
import argparse
import json
from pathlib import Path
import runpy
import struct

PACKET = Path(__file__).resolve().parent
V = runpy.run_path(str(PACKET.parent / "RE-002-node115-indexmap-wave5-collections-link/rebuild.py"))
X = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-revm-shared-link/rebuild.py"))
L = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-lru-link/rebuild.py"))
K, W, Q, J, R, S, T, F, digest, fields, read, require = (
    V[k] for k in ("K", "W", "Q", "J", "R", "S", "T", "F", "digest", "fields", "read", "require")
)
BASE = "d2c5b04b72db7d2f06ca1db86111a6aca9672ea0f9263f065f882f2defd9e755"
PREVIOUS = {
    "external-slots-link": ("ebfa03a959d9bf31eb5b3004c84bdbec13d8de3650bcf5c1a914fb238b24de51",
                            "c5c6a286fc3986fe0bcd1b4c12646a603a7099b5b8bf33955bb92a252474ee43"),
    "constant-references": ("125cde0266eaad95914fa30e2f192850e18cea2e7c6220fb9b06714ce0980af3",
                            "5492493a43deba55a00817f69427ad5ba000debb5c67cf932a4ac934cab77aab")
}
BINDINGS = "a06bacc4b8558da113cd5064008d689a829fc734f54fb8b80cf37119d49ebb2c"
LOCKS = {
    "sv1": Q["LOCK"],
    "sv2": "cc32fa6f79c41c83cb177e2794d2faea7c64c2170b718123bc924089fc34eadc",
    "w2b": "43169298e1e24882dc36e5a5bb11e35e3026334ada8122cd64d75defeba3b3d7",
    "w3_alloy25": "e1816dc1d858037ab3d1ec08ceac4c05aa40065b36db2c2932586414fc230e22",
    "w3_matrix": "898d3b0c71e4b2cbcb06622139537647d36530a01bcbd0fb474a2e10db714a59",
    "w3_revm41": X["CTX"]["LOCK"]
}
LENGTHS = {223, 381, 333, 1266, 444, 443, 638, 607, 639, 499}


def history(root):
    previous = []
    for name, expected in PREVIOUS.items():
        packet = root / ("RE-002-node115-thinlto-" + name)
        report, data = (packet / "linked-comparison.json").read_bytes(), (packet / "linked-code.bin").read_bytes()
        require((digest(report), digest(data)) == expected, "published interim placements")
        if name == "external-slots-link":
            raw = (packet / "bindings.json").read_bytes()
            require(digest(raw) == BINDINGS, "published external bindings")
            bound = {(k, n): dst for k, n, dst in json.loads(raw)["bindings"]}
        previous.append((name, {r["start"]: r for r in json.loads(report)["records"]}, data))
    return previous, bound


def retain(p, v, row, obj, code, refs, history, facts):
    previous, bound = history
    by_offset = {ref[0]: ref for ref in refs}
    built = bytearray(code)
    selected = {}
    native = read(p.text, v, len(code))
    equal = lambda: sum(a == b for a, b in zip(built, native, strict=True))
    steps = []
    for name, records, archive in previous:
        if v not in records:
            continue
        r = records[v]
        source = r.get("prior_sha256", r.get("unlinked_sha256"))
        require(source == digest(built) and r["before"] == equal() and r["id"] == row["id"] and
                r["end"] == p.frames[v] and r["target_body_sha256"] == digest(native), "prior source")
        if name == "external-slots-link":
            choices = {j: bound[by_offset[j][1], by_offset[j][3].name] for j in r["placed"]}
        else:
            choices = {}
            for old in r["fields"]:
                j, k, a, s = by_offset[old["offset"]]
                require((old["kind"], old["addend"]) == (k, a), "prior data relocation")
                if old["basis"] == "anonymous":
                    require(s.name == old["name"], "prior anonymous symbol")
                else:
                    x, y = p.resolve(obj, s)
                    pos = y["st_value"]
                    raw = x.get_section(y["st_shndx"]).data()[pos:pos+old["length"]]
                    require(digest(raw) == old["sha256"], "prior helper or literal")
                    if old["basis"] == "literal":
                        z = old["va"]-p.base
                        require(raw == p.ro[z:z+len(raw)], "literal address")
                    else:
                        layout = [(u, h, b, 4) for u, h, b, _ in fields(x, y)]
                        require(old["basis"] == "helper" and old["masked"] == [u for u, _, _, _ in layout] and
                                old["va"] in J["compatible"](p, raw, layout), "helper identity and fields")
                choices[j] = old["va"]
        for j, dst in choices.items():
            require(j not in selected and not any(built[j:j+4]), "new placement")
            f = F["field"](by_offset[j], "prior", dst, name)
            f["basis"] = name
            struct.pack_into("<i", built, j, dst+f["addend"]-v-j)
            selected[j] = f
        off = r["source_offset"]
        require(built == archive[off:off+len(code)] and digest(built) == r["source_body_sha256"] and
                equal() == r["after"] and
                [ref[0] for ref in refs if ref[0] not in selected] == [q["offset"] for q in r["relocations"]],
                "exact intermediate candidate")
        steps.append(dict(packet=name, source=source, sha256=digest(built), placements=choices,
                          offset=off, before=r["before"], after=equal()))
    require(row["source"]["body_sha256"] == digest(built), "prior registry candidate")
    facts["baseline_equal"][v] = equal()
    if steps:
        require(row["source"]["offset"] == steps[-1]["offset"] and steps[-1]["packet"] in row["source"]["path"],
                "original registry path")
        facts["prior_substitutions"].append(dict(id=row["id"], steps=steps))
    return selected


def prepare(p, args, lengths):
    raw = args.registry.read_bytes()
    require(digest(raw) == BASE, "partial registry")
    reg = {r["start"]: r for r in json.loads(raw)["windows"] if r["target"] == "node115"}
    p.md = W["capstone"].Cs(W["capstone"].CS_ARCH_X86, W["capstone"].CS_MODE_64)
    facts = dict(baseline_sha256=BASE, prior_substitutions=[], previous=PREVIOUS, bindings=BINDINGS,
                 baseline_equal={}, objects={}, locks={}, waves={}, excluded=[])
    p.rows, p.got_options, programs = {}, {}, {}
    for module, name in ((Q, "W2"), (X["CTX"], "W3")):
        path = module[name]
        census, archive = (path / "census.json").read_bytes(), (path / "bodies.bin").read_bytes()
        require((digest(census), digest(archive)) == (module["CENSUS"], module["ARCHIVE"]), "wave and images")
        facts["waves"][name] = [digest(census), digest(archive)]
        for w in json.loads(census)["records"]:
            v = w["start"]
            row = reg.get(v)
            if row is None or not any(q in row["label"].lower() for q in ("hashbrown", "indexmap")) or \
                    "thinlto" not in row["id"] or row["source"]["body_sha256"] == row["target_body_sha256"]:
                continue
            n, i, key = w["end"]-v, w["source_offset"], w["source_body_sha256"]
            if n not in lengths:
                continue
            code, native = archive[i:i+n], read(p.text, v, n)
            require(v not in p.rows and row["end"] == w["end"] == p.frames[v] and
                    row["target_body_sha256"] == digest(native) == w["target_body_sha256"] and digest(code) == key,
                    "source and target FDE")
            before = sum(a == b for a, b in zip(code, native, strict=True))
            p.rows[v] = dict(row, alternate_id=row["id"], source=dict(row["source"], body_sha256=key),
                             original_equal=before)
            programs.setdefault(w["bin_name"], []).append((w, row, code))
    require({r["end"]-v for v, r in p.rows.items()} == lengths and len(p.rows) == len(lengths), "distinct lengths")
    p.omit = set(p.rows)
    p.starts = sorted(p.frames)
    facts["allocator"] = W["A"]["imports"](p)
    return programs, facts, history(args.prior)


def members(p, args, lane, units, facts, prior):
    name = lane.removeprefix("thinlto_")
    directory = Q["SV1"].parent if name.startswith("sv") else Q["W2"] if name == "w2b" else X["CTX"]["W3"]
    facts["locks"][lane] = digest((directory / name / "Cargo.lock").read_bytes())
    require(facts["locks"][lane] == LOCKS[name], "locked program")
    prefixes = (lane, "core-", "alloc-", "foldhash-", "hashbrown-", "log4rs-", "alloy_rpc_types_eth-",
                "regex_automata-", "regex_syntax-", "revm_context-", "revm_precompile-", "jsonrpsee_core-", "indexmap-")
    paths = sorted(f for f in args.build.glob(lane+"-*.rcgu.o") if f.name.split(".")[1].startswith(prefixes))
    p.symbols, _ = T["objects"](paths)
    for w, row, code in units:
        v = w["start"]
        obj, t = p.symbols[w["symbol"]]
        refs = fields(obj, t)
        layout = [(q["offset"], q["kind"], q["addend"], q["width"]) for q in w["relocations"]]
        require(obj.filename == w["cgu"] and t["st_size"] == len(code) and not t["st_value"] and
                obj.get_section(t["st_shndx"]).data() == code and
                layout == [(j, k, a, 4) for j, k, a, s in refs] and all(code[j:j+4] == bytes(4) for j, _, _, _ in refs)
                and v in J["compatible"](p, code, layout), "unaltered compiler body and fields")
        facts["objects"][obj.filename] = digest((args.build / obj.filename).read_bytes())
        selected = retain(p, v, row, obj, code, refs, prior, facts)
        yield v, (obj, t, code, refs), selected

def users(p, slots):
    from bisect import bisect_right

    code = bytearray(p.text.data())
    base = p.text["sh_addr"]
    for v in p.rows:
        code[v-base:p.frames[v]-base] = bytes(p.frames[v]-v)
    result = []
    i = -1
    while (i := code.find(b"\xff\x15", i+1)) >= 0 and i+6 <= len(code):
        slot = base+i+6+struct.unpack_from("<i", code, i+2)[0]
        if slot in slots:
            fn = p.starts[bisect_right(p.starts, base+i)-1]
            if fn not in p.rows and (base+i-fn, slot) in p.inspect(fn)[1]:
                result.append((fn, base+i, slot))
    return result


def reserve(p, v, labels, marker, facts):
    from bisect import bisect_right

    slot = p.slot_for(v)
    calls = users(p, {slot})
    hashes = set()
    for fn, _, _ in calls:
        direct = p.inspect(fn)[0]
        if len(direct) == 1 and direct[0][0] < 128:
            hashes.add(direct[0][1])
    cap = {p.starts[bisect_right(p.starts, site)-1] for site in labels[marker]}
    options = sorted(q for q in cap if q not in p.rows and 390 <= p.frames[q]-q <= 480 and
                     p.imports["_rjem_mallocx"] in {dst for j, dst in p.inspect(q)[1]})
    nearest = min(options, key=lambda q: (abs(q-v), q))
    facts["reserve"] = dict(slot=slot, uses=calls, hashes=sorted(hashes), options=options)
    hashed, = hashes
    (j, writer), = p.inspect(hashed)[0]
    require(p.frames[writer]-writer == 471, "writer")
    peers = []
    raw = read(p.text, hashed, p.frames[hashed]-hashed)
    for q in p.by_length[len(raw)]:
        if q in p.rows:
            continue
        calls = p.inspect(q)[0]
        if len(calls) == 1 and calls[0][0] == j and p.frames[calls[0][1]]-calls[0][1] == 471:
            peers.append(q)
    facts["reserve"].update(copies=sorted(peers), writer=writer, offset=j)
    return nearest, min(peers, key=lambda q: (abs(q-v), q))


def table(p, code, v, links, options, controls):
    attempted = []
    for q in options:
        trial = bytearray(code)
        for f in links:
            dst = q if f["role"] == "empty" else f["destination"]
            struct.pack_into("<i", trial, f["offset"], dst-v-f["offset"]+f["addend"])
        attempted.append(dict(dst=q, sha256=digest(trial)))
    dst, = [r["dst"] for r in attempted if r["sha256"] == p.rows[v]["target_body_sha256"]]
    for f in links:
        if f["role"] == "empty":
            controls.discard((v, f["offset"], dst))
            controls.add((v, f["offset"], f["destination"]))
            f["support"]["nearest"] = f["destination"]
            f.update(destination=dst, basis="whole-body trial")
    return attempted



def compare(args):
    p = S["Placement"](args.build)
    programs, facts, prior = prepare(p, args, LENGTHS)
    raw_path = b"/rust/deps" + L["RAW"]
    data = struct.pack("<QQII", 0, len(raw_path), 37, 40)
    markers = [q for q, z in p.slots.items() if p.relro["sh_addr"] <= q <= p.relro["sh_addr"]+p.relro["sh_size"]-24
               and p.ro[z-p.base:z-p.base+len(raw_path)] == raw_path and read(p.relro, q, 24) == data]
    marker, = markers
    message, = {f["va"] for _, rows, _ in prior[0] for v, r in rows.items() if v in p.rows and
                any(t["va"] == marker for t in r.get("fields", []))
                for f in r.get("fields", []) if p.ro[f["va"]-p.base:f["va"]-p.base+28] == b"Hash table capacity overflow"}
    facts["anchors"] = dict(marker=marker, message=message)
    p.excluded = set(p.rows)
    K["U"]["U"]["outside"](p)
    labels, _, _ = S["external_refs"](p.text, p.rows, set())
    facts["empty_trials"] = {}
    controls, compiled, predicted = set(), {}, {}
    for lane, units in sorted(programs.items()):
        for v, group, selected in members(p, args, lane, units, facts, prior):
            obj, t, code, refs = group
            compiled[digest(code)] = group
            links, empty = [], []
            if len(code) == 1266:
                cap, hashed = reserve(p, v, labels, marker, facts)
            for ref in refs:
                j, k, a, s = ref
                choices = []
                if j in selected:
                    f = selected[j]
                elif s.name in p.imports:
                    f = R["static_link"](p, obj, ref, {})
                    choices = [p.imports["_rjem_malloc"]]
                elif k == 4:
                    x, y = p.resolve(obj, s)
                    raw = x.get_section(y["st_shndx"]).data()
                    choices = J["compatible"](p, raw, [(u, h, b, 4) for u, h, b, _ in fields(x, y)])
                    dst = min(choices, key=lambda q: (abs(q-v), q))
                    support = dict(compiler=digest(raw), size=len(raw), options=choices)
                    if len(code) == 1266:
                        support["nearest"] = dst
                        if "fallible_with_capacity" in s.name:
                            dst = cap
                            choices = list(set(choices) | set(facts["reserve"]["options"]))
                        else:
                            dst = hashed
                            choices = list(set(choices) | set(facts["reserve"]["copies"]))
                    f = F["field"](ref, "callee", dst, support)
                    f["basis"] = "outside" if len(code) == 1266 else "nearest"
                else:
                    require(k == 2, "constant reference")
                    x, y = p.resolve(obj, s)
                    sec = x.get_section(y["st_shndx"])
                    if sec.name.startswith(".data.rel.ro") and sec["sh_size"] == 32:
                        (off, typ, delta, symbol), = fields(x, y)
                        owner, ctrl = p.resolve(x, symbol)
                        pos = ctrl["st_value"] + delta
                        values = owner.get_section(ctrl["st_shndx"]).data()[pos:pos+16]
                        require((off, typ) == (0, 1) and values == bytes([255])*16 and
                                sec.data() == bytes(32), "empty table and control group")
                        choices = sorted(addr for addr, z in p.slots.items()
                                         if p.relro["sh_addr"] <= addr <= p.relro["sh_addr"]+p.relro["sh_size"]-32
                                         and 0 <= z-p.base <= len(p.ro)-16 and p.ro[z-p.base:z-p.base+16] == values
                                         and read(p.relro, addr, 32) == bytes(32)
                                         and all(addr+h not in p.slots for h in (8, 16, 24)))
                        require(len(choices) == 62, "all candidate empty descriptors")
                        require(any(q["destination"] == marker for q in selected.values()), "linked marker")
                        empty = choices
                        control, = {p.slots[q] for q in choices}
                        require(facts.setdefault("control", control) == control, "all 62 controls agree")
                        dst = min(choices, key=lambda q: (abs(q-marker), q))
                        f = F["field"](ref, "empty", dst, dict(marker=marker, control=p.slots[dst]))
                        f["basis"] = "nearest"
                    elif sec.name == ".rodata.cst16":
                        raw = sec.data()[y["st_value"]:y["st_value"]+16]
                        require(raw == bytes([255])*16 and not y["st_value"] % 16, "empty control group")
                        f = F["field"](ref, "vector", facts["control"], raw.hex())
                    elif sec.name.startswith(".rodata._ZN"):
                        addr, offsets = X["switch"](p, obj, t, s, v)
                        f = F["field"](ref, "switch", addr, offsets)
                    elif sec.name.startswith(".data.rel.ro"):
                        path, line, col = S["R"]["source_location"](x, y)
                        require(path.endswith(L["RAW"]), "0.16.1 coordinate")
                        require((line, col) == (37, 40), "capacity error")
                        locations = W["I"]["locations"](p)
                        choices = [marker] + [q for q, tag in locations.items() if tag == (L["RAW"], line, col)]
                        dst, = [q for q in choices if not labels[q]]
                        f = F["field"](ref, "location", dst, dict(path=L["RAW"].decode(), line=line, col=col))
                        f["basis"] = "unused vendor copy"
                    else:
                        raw, choices = p.literal(x, y)
                        require(message in choices and raw == b"Hash table capacity overflow", "same overflow literal")
                        dst, site = S["closest_reference"](labels, choices, v)
                        f = F["field"](ref, "message", dst, dict(site=site, literal=raw.decode()))
                        f["basis"] = "nearest"
                links.append(f)
                controls.update((v, j, q) for q in choices if q != f["destination"])
            if empty:
                facts["empty_trials"][v] = table(p, code, v, links, empty, controls)
            predicted[v] = links, []
    return Q["finish"](p, compiled, predicted, facts, controls)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry", type=Path)
    parser.add_argument("build", type=Path)
    parser.add_argument("--prior", type=Path, default=PACKET.parent)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in compare(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift " + name)
        print(f"{digest(data)}  {name}")

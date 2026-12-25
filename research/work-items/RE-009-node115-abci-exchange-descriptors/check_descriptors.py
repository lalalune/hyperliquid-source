"""Rebuild and replay the data sections referenced by both #115 Exchange launchers."""
from argparse import ArgumentParser
from collections import Counter
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
LAUNCH = HERE.parent / "RE-009-node115-abci-exchange-launch"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare_data, digest as sha, loads_evidence, require

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
LOW, HIGH = 0x2b7f5b0, 0x54423c0
SCOPE = (LOW, HIGH)
VISIT = "research/work-items/RE-009-node115-abci-visit-descriptors"
LOCUS = "research/work-items/RE-009-node115-abci-locus-parallel"
LEAF = "research/work-items/RE-009-node115-abci-root-leaf-lists"
# Pin the three published shards and the Visit compiler output, not unrelated registry entries.
SHARDS = {
    "research/data-windows/fp-abci-visit-descriptors.json":
        "9bb5144d14e5421ddeb61b33f62e5c996a10cbc52aa8af2bae4345e2975d6d49",
    "research/data-windows/abci-locus-parallel.json":
        "d411afd8edaea3249bccc4d8e40573e6a16dcadfe332e24e968dd6b2ee15b66f",
    "research/data-windows/fp-abci-root-leaf-copies.json":
        "22b2ba9529167617481a103fa20606cb653f7bf32466ad96ed3e114778513145",
}
MODEL_SHA = "32f03aa2c7d5ad1418e42117350a3508553f24b17881ac3f7644a32deb2f8707"
CANDIDATES_SHA = "fe2558227423dbde1fb69839672aa1b0c0476a67790834ece48f379534de469d"

BASE = {LOW: 0x644b2d0, HIGH: 0x64a8160}
SKIP = {0x644b2d0: "Locus", 0x64a8160: "Locus",
        0x64a8390: "u64 leaf copy", 0x64a8480: "u64 leaf copy"}
ROLE = {0: "drop", 24: "visit", 32: "create"}


def inputs():
    files = [LAUNCH / name for name in ("bodies.bin", "records.json", "launch.rs")]
    files.append(HERE / "layout.rs")
    return {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in files}


def runtime(libs, source, opt):
    """Check receiver types, offsets and drop through erased pointers in a test-only build."""
    from compiler import BASE as rustc
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        (Path(tmp) / "launch.rs").write_text(source + "\n" + (HERE / "layout.rs").read_text())
        subprocess.run([*rustc, *libs, "--test", "-Copt-level=" + opt, "launch.rs"],
                       cwd=tmp, check=True)
        out = subprocess.check_output(["./launch", "--exact", "erased_receivers", "--nocapture"],
                                      cwd=tmp, text=True)
    fields = []
    for line in out.splitlines():
        if "FIELD|" in line:
            key, offset, tag, size, align, mask, ty = line.split("FIELD|")[1].split("|")
            fields.append(dict(label=key, capture_offset=int(offset), tag=int(tag), size=int(size),
                               align=int(align), drop_mask=int(mask), rust_type=ty))
    require(len(fields) == 59 and "1 passed" in out, "receiver count")
    print("opt", opt, len(fields), "projections, distinct types", len({r["rust_type"] for r in fields}),
          "observed drops", sum(bool(r["drop_mask"]) for r in fields))
    return fields


def object_tables(t, libs, source, parent):
    import check_launch as launch
    import compiler
    start = parent["start"]
    print("compiler", *compiler.BASE, *compiler.OPT, *compiler.CFG[start])
    obj, sec, code, link = compiler.compile_probe(libs, start, source)
    require(sha(code) == parent["source_body_sha256"], "wrong launcher build")
    pc, size = link.functions["launch"]
    relas = sorted(obj.relocations(sec).items())
    require(size == len(code) and
            [dict(offset=k, kind=kind, width=4, addend=add)
             for k, (kind, _, add) in relas] == parent["relocations"], "launcher operand set")
    bindings, rows, blob = [], [], bytearray()
    seen, linked = set(), set()
    for model, (k, (kind, sym, _)) in zip(parent["tables"], relas[:45], strict=True):
        addr = link.destination(pc+k, kind)
        index = obj.syms[sym][2]
        header = obj.sh[index]
        require((header[1], header[2], header[5], header[8]) == (1, 3, 40, 8),
                "descriptor input section")
        raw = obj.section(index)
        offset = link.image._offset(".data.rel.ro", addr)
        require(link.image.data[offset:offset+40] == raw, "linked table bytes")
        # Follow each relocation all the way to the instruction loading its Rust tag.
        methods = compiler.table_methods(t, obj, sym, model, link, addr)
        bindings.append(methods)
        seen.add(index)
        linked.add(addr)
        slots = [dict(offset=off, kind=op, addend=add, role=ROLE[off])
                 for off, (op, _, add) in sorted(obj.relocations(index).items())]
        rows.append(dict(section=obj.section_name(index), pc32_offset=k, slots=slots))
        blob.extend(raw)
    require(len(seen) == len(linked) == 45, "merged source descriptors")
    require(compiler.stable(launch.encode(bindings)) ==
            compiler.stable(launch.encode(parent["source_methods"])), "witness symbols")
    print(hex(start), len(rows), "ET_REL and linked tables", sum(len(r["slots"]) for r in rows),
          "method slots, table bytes", sha(blob))
    return rows, blob


def mutants(t, libs, source, parent):
    """Remove a destructor without changing raw data. Keep size while changing alignment."""
    import compiler
    for tag, old, new, cause in [(2, "perp_dexs: Tracked", "perp_dexs: Entry", "method positions"),
                                 (5, "Entry<[u64; 2], 5>", "Entry<[u32; 4], 5>", "source vtable layout")]:
        obj, sec, code, link = compiler.compile_probe(libs, LOW, source.replace(old, new))
        k, (op, sym, _) = sorted(obj.relocations(sec).items())[tag-1]
        addr = link.destination(link.functions["launch"][0] + k, op)
        expected = parent["tables"][tag-1]
        raw = obj.section(obj.syms[sym][2])
        raw_equal = raw == t.read(int(expected["destination"], 16), 40)
        require(raw_equal == (tag == 2), "mutant raw equality")
        wrong = (dict(expected, methods=expected["methods"][1:]) if tag == 2
                 else dict(expected, align=4))
        compiler.table_methods(t, obj, sym, wrong, link, addr)
        try:
            compiler.table_methods(t, obj, sym, expected, link, addr)
        except ValueError as exc:
            require(str(exc) == cause, "unexpected rejection")
        else:
            raise ValueError("mutant accepted")
        print("rejected tag", tag, "raw table equal", raw_equal, "reason", cause,
              "mutant launcher", len(code), sha(code))


def compile_all(t, parents, deps):
    import compiler
    source = (LAUNCH / "launch.rs").read_text()
    libs = compiler.libraries(deps)
    fields = runtime(libs, source, "0")
    require(fields == runtime(libs, source, "3"), "optimized receiver observations")
    objects, data = [], bytearray()
    for parent in parents:
        rows, body = object_tables(t, libs, source, parent)
        objects.extend(rows)
        data.extend(body)
    mutants(t, libs, source, parents[0])
    return fields, objects, bytes(data)


def references(t, wanted):
    import check_launch as launch
    # A ModR/M with mod=00 and r/m=101 precedes a RIP displacement.
    # Overlap the candidates. Include up to 8 trailing immediate bytes.
    text = next(s for s in t.sections if s["name"] == ".text")
    base = text["address"]
    body = t.read(base, text["size"])
    candidates = set()
    for m in re.finditer(rb"[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", body[:-4]):
        k = m.start() + 1
        dest = base + k + 4 + struct.unpack_from("<i", body, k)[0]
        if 0x644b2d0 - 8 <= dest < 0x644b9d8 or 0x64a8160 - 8 <= dest < 0x64a8868:
            candidates.update((base+k, d) for d in range(dest, dest+9) if d in wanted)
    copies = ROOT / "research/byte-windows/exact-copies-differing-callees.json"
    sites = {va: [] for va in wanted}
    decoded = set()
    for path in (launch.SHARD, copies):
        for w in json.loads(path.read_bytes())["windows"]:
            owner = int(str(w["start"]), 0)
            if owner not in (*SCOPE, 0x566ff20):
                continue
            code = t.body(owner)
            require(w["component"] == "abci" and w["target"] == "node115"
                    and not w.get("dependency") and w["target_body_sha256"] == sha(code),
                    "reference owner")
            for k, (ins, dest) in launch.refs(t, owner, code).items():
                if dest in wanted:
                    require(ins.mnemonic == "lea", "descriptor reference")
                    sites[dest].append(dict(instruction=hex(ins.address), owner=w["id"]))
                    decoded.add((owner+k, dest))
    require(candidates == decoded and len(decoded) == 93, "unattributed code reference")
    return sites


def native_relocations(t, wanted):
    rela = next(s for s in t.sections if s["name"] == ".rela.dyn")
    positions = {addr+k for addr in wanted for k in range(40)}
    dynamic = {}
    for va, info, addend in struct.iter_unpack("<QQq", t.read(rela["address"], rela["size"])):
        require(addend not in wanted, "unexpected dynamic reference")
        if va in positions:
            require(va not in dynamic and info == 8, "target relocation")
            dynamic[va] = (info, addend)
    return dynamic


def target_pairs(t, parents):
    """Diagnostic between target instantiations only. No source or method-body credit."""
    import check_launch as launch
    pairs = []
    for left, right in zip(*(p["tables"] for p in parents), strict=True):
        for a, b in zip(left["methods"], right["methods"], strict=True):
            require(a["slot"] == b["slot"], "paired methods")
            x, y = int(a["destination"], 16), int(b["destination"], 16)
            first, second = t.body(x), t.body(y)
            where = dict(tag=left["tag"], role=ROLE[a["slot"]], lower=hex(x), upper=hex(y))
            if x == y:
                where.update(result="same address")
            elif len(first) != len(second):
                where.update(result="unequal length", lengths=[len(first), len(second)])
            else:
                f, g = launch.refs(t, x, first), launch.refs(t, y, second)
                fields = sorted(f)
                require(first != second and fields == sorted(g) and
                        launch.uw.same_code(first, [(k, 4) for k in fields], second), "method body")
                where.update(result="operand differences", operand_offsets=fields)
            pairs.append(where)
    print("native pairs", dict(Counter((m["role"], m["result"]) for m in pairs)))
    return pairs


def validate(t, parents, fields, objects, blob):
    require(len(blob) == 3600 and len(objects) == 90 and len(fields) == 59, "source extents")
    require(len({r["rust_type"] for r in fields}) == 45, "receiver classes")
    wanted = {va + i*40 for va in BASE.values() for i in range(45)}
    sites = references(t, wanted)
    dynamic = native_relocations(t, wanted)
    rows = []
    for parent in parents:
        start = parent["start"]
        names = set()
        for i, table in enumerate(parent["tables"]):
            va = int(table["destination"], 16)
            require(va == BASE[start] + i*40 and table["tag"] == i+1, "descriptor range")
            drop = table["methods"][0]["slot"] == 0
            ty = fields[table["ordinals"][0]]["rust_type"]
            for pos, name in zip(table["ordinals"], table["labels"], strict=True):
                obs = fields[pos]
                require((obs["label"], obs["capture_offset"]) == (name, 8*(15+pos) if pos else 0)
                        and (obs["tag"], obs["size"], obs["align"]) ==
                        (i+1, table["size"], table["align"])
                        and obs["rust_type"] == ty and obs["drop_mask"] == (1 << (i+1) if drop else 0)
                        and ("launch::Owned<" in obs["rust_type"]) == drop, "receiver layout")
            model = objects[len(rows)]
            names.add(model["section"])
            relocation = parent["relocations"][i]
            require(model["section"].startswith(".data.rel.ro.") and
                    relocation == dict(kind=2, offset=model["pc32_offset"], width=4, addend=-4),
                    "source descriptor reference")
            links = []
            for method, obj in zip(table["methods"], model["slots"], strict=True):
                slot = method["slot"]
                require(obj == dict(offset=slot, kind=1, addend=0, role=ROLE[slot]),
                        "source method relocation")
                links.append(dict(offset=slot, width=8, kind=8, addend=int(method["destination"], 16)))
            off = len(rows)*40
            src, target = blob[off:off+40], t.read(va, 40)
            metrics = compare_data(src, target, links, dynamic, va)
            require(metrics["raw_equal"], "raw descriptor bytes")
            rows.append(dict(address=va, launcher=start, tag=i+1, ordinals=table["ordinals"],
                             source_offset=off, source_body_sha256=sha(src), model=model,
                             target_body_sha256=sha(target), relocations=links, sites=sites[va],
                             comparison=metrics, excluded=SKIP.get(va)))
        require(len(names) == 45, "distinct section names")
    return dict(target_sha256=SHA, inputs=inputs(), tables_sha256=sha(blob), receivers=fields,
                native_method_pairs=target_pairs(t, parents), records=rows)


def selected_windows(windows):
    """Require exactly one full window per launcher address in the three owner shards."""
    selected = {}
    for w in windows:
        va = w["address"]
        if not any(va < b+45*40 and va+w["size"] > b for b in BASE.values()):
            continue
        require(va not in selected, "duplicate Exchange descriptor")
        require(w["size"] == 40 and w["section"] == ".data.rel.ro"
                and w["target"] == "node115" and w["component"] == "abci"
                and not w.get("dependency"), "descriptor owner")
        selected[va] = w
    require(selected.keys() == {b+40*i for b in BASE.values() for i in range(45)},
            "Exchange descriptor coverage")
    return selected


class Published:
    """Read the registry as a second witness. Nothing here generates a data window."""

    def __init__(self):
        index = loads_evidence((ROOT / "research/data-windows.json").read_bytes())
        require(index["targets"]["node115"] == dict(path="artifacts/node/115/hl-node", sha256=SHA),
                "registry target")
        require("research/data-windows/abci-exchange-descriptors.json" not in index["shards"],
                "duplicate Exchange shard")
        windows = []
        for path, expected in SHARDS.items():
            data = (ROOT / path).read_bytes()
            require(index["shards"].count(path) == 1 and sha(data) == expected, path)
            windows.extend(loads_evidence(data)["data_windows"])
        self.windows = selected_windows(windows)

        def evidence(path):
            data = (ROOT / path).read_bytes()
            require(sha(data) == index["evidence_sha256"][path], "registry digest " + path)
            return data

        self.sources = {p: evidence(p) for p in
                        (VISIT + "/model.bin", LOCUS + "/tables.bin", LEAF + "/probe.bin")}
        self.records = {p: loads_evidence(evidence(p)) for p in
                        (VISIT + "/candidates.json", LOCUS + "/records.json", LEAF + "/copies.json")}
        candidates = self.records[VISIT + "/candidates.json"]
        require(index["evidence_sha256"][VISIT + "/candidates.json"] == CANDIDATES_SHA
                and candidates["target_sha256"] == SHA, "Visit candidates")
        self.candidates = {int(r["address"], 16): r for r in candidates["records"]}
        require(len(self.candidates) == len(candidates["records"]) == 1502, "Visit addresses")
        data = (ROOT / VISIT / "model.json").read_bytes()
        require(sha(data) == MODEL_SHA, "Visit model")
        model = loads_evidence(data)
        self.layouts = model["layouts"]
        require(len(self.layouts) == 93 and len(self.sources[VISIT + "/model.bin"]) == 93*40
                and model["model_sha256"] == sha(self.sources[VISIT + "/model.bin"])
                and model["crate_sha256"] == sha((ROOT / VISIT / "crate/src/lib.rs").read_bytes()),
                "Visit compiler inputs")

    def check(self, row, body):
        va = row["address"]
        w, candidate = self.windows[va], self.candidates[va]
        kept = va not in SKIP
        require(row["excluded"] == SKIP.get(va), "launcher ownership")
        require((candidate["state"], candidate["covered_by"]) ==
                (("kept", []) if kept else ("covered", [w["id"]])), "Visit owner")
        require(candidate["address"] == hex(va) and w["address"] == va
                and candidate["size"] == 40 and len(body) == 40
                and candidate["target_body_sha256"] == w["target_body_sha256"] ==
                row["target_body_sha256"] == row["source_body_sha256"] == sha(body),
                "descriptor identity")
        sites = [dict(site=s["instruction"], window=s["owner"], component="abci", dependency=None)
                 for s in row["sites"]]
        require(candidate["owners"] == [["abci", None]] and not candidate["data_references"]
                and not candidate["inner_references"] and
                sorted(candidate["code_references"], key=lambda s: s["site"]) ==
                sorted(sites, key=lambda s: s["site"]), "Visit reference sites")
        links = row["relocations"]
        require(candidate["relocations"] == links and candidate["visit"][0] == hex(links[-2]["addend"])
                and candidate["children"][0] == hex(links[-1]["addend"]), "Visit RELA bindings")

        # The compiler can fold methods of same-size types. Only the +0 relocation proves drop.
        size, align = struct.unpack_from("<QQ", body, 8)
        slots = row["model"]["slots"]
        layout = f"{'d' if slots[0]['offset'] == 0 else 'n'}_{size}_{align}"
        require((candidate["layout"], candidate["item_size"], candidate["item_align"]) ==
                (layout, size, align), "Visit receiver layout")
        model = self.layouts[layout]
        methods = model["model_relocations"]
        require(model["section"].startswith(".data.rel.ro.") and
                [(m["offset"], m["kind"], m["addend"]) for m in methods] ==
                [(s["offset"], s["kind"], s["addend"]) for s in slots], "Visit model relocations")
        for m in methods:
            sym = m["symbol"]
            if m["offset"] == 0:
                require(sym == "", "Visit drop relocation")
            else:
                name = {24: "5visit", 32: "8children"}[m["offset"]]
                require(f"_{size}_{align}$u20$as$u20$visitdesc..Visit$GT$" + name + "17h" in sym,
                        "Visit method symbol")
        pos = model["source_offset"]
        require(pos >= 0 and pos % 40 == 0 and self.sources[VISIT + "/model.bin"][pos:pos+40] == body
                and model["source_body_sha256"] == sha(body), "Visit model bytes")

        # Equal machine words and addends need not denote the same supplying field or code site.
        if kept:
            path, source, key = VISIT + "/candidates.json", VISIT + "/model.bin", "records"
        elif SKIP[va] == "Locus":
            path, source, key = LOCUS + "/records.json", LOCUS + "/tables.bin", "tables"
        else:
            path, source, key = LEAF + "/copies.json", LEAF + "/probe.bin", "records"
        pointer = w["relocations"]["pointer"]
        records = self.records[path][key]
        require(w["evidence"] == w["relocations"]["path"] == path and len(pointer) == 3
                and pointer[::2] == [key, "relocations"] and type(pointer[1]) is int
                and 0 <= pointer[1] < len(records), "registry pointer")
        record = records[pointer[1]]
        require(int(str(record["address"]), 0) == va and record["relocations"] == links
                and record["target_body_sha256"] == sha(body), "registry record binding")
        # Locus stores per-record offsets. The copies all reuse the first leaf probe table.
        offset = pos if kept else (record["offset"] if key == "tables" else 0)
        require(w["source"] == dict(path=source, encoding="binary", offset=offset,
                                    length=40, body_sha256=sha(body))
                and self.sources[source][offset:offset+40] == body, "registry source")
        return layout


def crosscheck(rows, blob):
    published = Published()
    layouts = {}
    for row in rows:
        pos = row["source_offset"]
        layouts[row["address"]] = published.check(row, blob[pos:pos+40])
    require(layouts.keys() == published.windows.keys(), "cross-check addresses")
    print("Visit candidates", CANDIDATES_SHA, "model", MODEL_SHA)
    for name, group, count, distinct in [("all owners", rows, 90, 27),
                                         ("Visit", [r for r in rows if not r["excluded"]], 86, 26)]:
        classes = {layouts[r["address"]] for r in group}
        require((len(group), len(classes)) == (count, distinct), "cross-check layout totals")
        print(name, len(group), "tables", len(classes), "layouts",
              sum(len(r["sites"]) for r in group), "code sites",
              sum(len(r["relocations"]) for r in group), "RELATIVE fields",
              sum(len(r["relocations"]) == 3 for r in group), "drop")
        for key in ("bytes", "raw_equal_bytes", "relocation_bytes", "equal_non_relocation_bytes"):
            print(key, sum(r["comparison"][key] for r in group))
    print("existing owners: Visit 86, Locus 2, leaf copies 2. New registrations: 0.")


def main():
    parser = ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--write", action="store_true", help="rebuild only tables.bin and records.json")
    parser.add_argument("--deps", type=Path)
    opts = parser.parse_args()
    sys.path.insert(0, str(LAUNCH))
    import check_launch as launch
    require(launch.SHA == SHA and launch.SCOPE == SCOPE, "launcher scope")
    target = launch.Target()
    print("node #115", SHA)
    parent = json.loads((LAUNCH / "records.json").read_bytes())
    launch.replay(target, parent, (LAUNCH / "bodies.bin").read_bytes())
    records, raw = HERE / "records.json", HERE / "tables.bin"
    if opts.rebuild or opts.write:
        fields, objects, blob = compile_all(target, parent["records"], opts.deps)
    else:
        saved = json.loads(records.read_bytes())
        fields = saved["receivers"]
        objects = [r["model"] for r in saved["records"]]
        blob = raw.read_bytes()
    result = validate(target, parent["records"], fields, objects, blob)
    crosscheck(result["records"], blob)
    for path, data in [(raw, blob), (records, launch.encode(result))]:
        if opts.write:
            path.write_bytes(data)
        require(data == path.read_bytes(), path.name)
        print(path.name, len(data), sha(data))


if __name__ == "__main__":
    main()

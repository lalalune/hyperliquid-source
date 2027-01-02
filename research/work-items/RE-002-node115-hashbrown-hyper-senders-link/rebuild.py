"""Place MPSC and oneshot sender drops from the Wave 20 Hyper compiler probe."""
import argparse
import json
from io import BytesIO
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
U = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-hyper-body-link/rebuild.py"))
I, M, G, F, S, J, A, T, digest, read, require = (
    U[k] for k in ("I", "M", "G", "F", "S", "J", "A", "T", "digest", "read", "require")
)
METHODS = {
    2: (
        "w6_h2_hyper_tokio_exact-5f6d46c231a4382f.hyper-ac2ad4e7a9f2182b.hyper.12d04275b433993-cgu.03.rcgu.o.rcgu.o",
        ("_ZN4core3ptr131drop_in_place$LT$tokio..sync..oneshot..Sender$LT$core..result..Result$LT$hy"
         "per..upgrade..Upgraded$C$hyper..error..Error$GT$$GT$$GT$17h73833b0ed4658db6E"),
        "18b6a3bf78b216eaaa1ecd33e02062b502d897cc42f74eea20c01d1c6c074db7", 7),
    9: (
        "w6_h2_hyper_tokio_exact-5f6d46c231a4382f.hyper-ac2ad4e7a9f2182b.hyper.12d04275b433993-cgu.10.rcgu.o.rcgu.o",
        ("_ZN4core3ptr131drop_in_place$LT$tokio..sync..oneshot..Sender$LT$core..result..Result$LT$hy"
         "per..upgrade..Upgraded$C$hyper..error..Error$GT$$GT$$GT$17h73833b0ed4658db6E"),
        "1b80a131f59f7a55577f922502d6bba745e6b53fcfc3359d9ce6bafc40f6939a", 10),
    10: (
        "w6_h2_hyper_tokio_exact-5f6d46c231a4382f.hyper-ac2ad4e7a9f2182b.hyper.12d04275b433993-cgu.12.rcgu.o.rcgu.o",
        ("_ZN4core3ptr282drop_in_place$LT$core..option..Option$LT$tokio..sync..oneshot..Sender$LT$co"
         "re..result..Result$LT$http..response..Response$LT$hyper..body..body..Body$GT$$C$$LP$hyper."
         ".error..Error$C$core..option..Option$LT$http..request..Request$LT$hyper..body..body..Body$"
         "GT$$GT$$RP$$GT$$GT$$GT$$GT$17h5aced31a628e8947E"),
        "84c407a91b5e7f21e5a8cbe84ae917f98522ec7f3a04e7f9ad0d9656ffbda431", 16),
    12: (
        "w6_h2_hyper_tokio_exact-5f6d46c231a4382f.hyper-ac2ad4e7a9f2182b.hyper.12d04275b433993-cgu.14.rcgu.o.rcgu.o",
        ("_ZN4core3ptr127drop_in_place$LT$futures_channel..mpsc..Sender$LT$core..result..Result$LT$b"
         "ytes..bytes..Bytes$C$hyper..error..Error$GT$$GT$$GT$17h193976a3c451c401E.llvm.149106070028"
         "7008208"),
        "95c61afe2719b36d61b8e88f860cd0d264fb701a71fa6f2df9fd1b46b47d0a33", 28),
    21: (
        "w6_h2_hyper_tokio_exact-5f6d46c231a4382f.w6_h2_hyper_tokio_exact.c4eb5ca882850a3b-cgu.00.rcgu.o",
        ("_ZN4core3ptr74drop_in_place$LT$core..option..Option$LT$hyper..body..body..Sender$GT$$GT$17"
         "h8dfeb69d7a0fc19eE"),
        "bc441c0c2313a464811daa1fa9414e0f3b6413a7ec533af704687ee24f3b292d", 10),
}


def methods(p, root, files):
    results, required = {}, set()
    p.symbols = {}
    for key, (member, symbol, sha, count) in files.items():
        path, = sorted(root.glob("**/deps/"+member))
        obj = ELFFile(BytesIO(path.read_bytes()))
        obj.filename = member
        t, = obj.get_section_by_name(".symtab").get_symbol_by_name(symbol)
        group, hits = G["section"](p, obj, t)
        require(digest(group[2]) == sha and len(hits) == count, "compiler symbol and full compatible cohort")
        results[key] = group, hits
        for _, _, _, s in group[3]:
            if not isinstance(s["st_shndx"], int) and s.name not in p.imports:
                required.add(s.name)
    for path in sorted(root.glob("**/deps/*.rcgu.o")):
        data = path.read_bytes()
        if not data.startswith(b"\x7fELF") or not any(n.encode() in data for n in required):
            continue
        obj = ELFFile(BytesIO(data))
        obj.filename = path.name
        for t in obj.get_section_by_name(".symtab").iter_symbols():
            if isinstance(t["st_shndx"], int) and t.name in required:
                p.symbols[t.name] = obj, t
    require(required <= p.symbols.keys(), "all references")
    return results


def bindings(p, key, group, table, facts, slots):
    obj, _, _, refs = group
    fields, first, choices, labels, proof = [], {}, {}, {}, {}
    for ref in refs:
        j, k, a, s = ref
        name = s.name or obj.get_section(s["st_shndx"]).name
        try:
            pool, role, why = J["options"](p, obj, ref, table)
        except ValueError as exc:
            require(str(exc) == "compiler callee" and key == 10 and k == 9 and "9drop_slow" in name,
                    "missing release method")
            x, y = p.resolve(obj, s)
            (_, _, data, _), hits = G["section"](p, x, y)
            require(not hits and len(data) == 212, "alternate release code")
            pool, role, why = [], "GOT", dict(compiler=digest(data), size=len(data))
        extra = slots if "9drop_slow" in name else set()
        if extra:
            why = dict(compiler=why, original=list(pool))
        opts = list(pool)+sorted(extra-set(pool))
        fields.append((j, k, a, name))
        labels[name], proof[name] = role, why
        require(first.setdefault(name, list(pool)) == list(pool), "initial alternatives")
        require(opts and choices.setdefault(name, opts) == opts, "complete alternatives")
    return first, choices, fields, labels, proof


def place(v, group, fields, pools, native):
    common = {name: values[0] for name, values in pools.items() if len(values) == 1}
    choices = {name: values for name, values in pools.items() if len(values) > 1}
    chosen, log = I["solve"](v, group[2], fields, common, choices, native)
    return common | chosen, dict(log, ordered=choices)



CENSUS = "research/work-items/RE-002-i3929-harness-same-extent-census/"
SUPERVISION = "research/work-items/RE-001-node115-foundation-supervision/"
CLAIMS = {
    "research/byte-windows.json": "328f1a6c1ae1a8f7e52127b33e335aacb82d29425a604b2426a08e59f9bd221c",
    CENSUS+"bodies.bin": "01766d1b81aa41e9eef0f90ca444834740834f6f6b18c74a5d14c208c6b86ae3",
    CENSUS+"census.json": "a0f9ec4bf74ba8482d995cf1cd2d9c840e880ed7c52bfc872291e463311321cf",
    SUPERVISION+"rebuilt.hex": "9f336323e29370c909cbc16dbf8259139d76f2910817ad94cc50e47a7aa6b47b",
    SUPERVISION+"records.json": "e11f145e08e26a3c818f7815d5d5aac6b7f7174295c22a1a6e2bf68b7562b9a4",
}


def archive(args, members):
    content = {}
    for name, sha in CLAIMS.items():
        data = (args.claims / name).read_bytes()
        require(digest(data) == sha, "input digest "+name)
        content[name] = data
    sites = {v for group, hits in members.values() for v in hits}
    rows = {w["start"]: w for w in json.loads(content["research/byte-windows.json"])["windows"]
            if w["start"] in sites and w["target"] == "node115"}
    require(rows.keys() == sites and len(sites) == 71, "registered cohort")
    return rows, content


def earlier(result, owners, content):
    """Recheck the original sections and observations only after complete linked equality."""
    import sys
    sys.path.insert(0, str(PACKET.parents[2]/"tools"))
    from byte_progress import compare as measure
    reports = {name: json.loads(content[name]) for name in (CENSUS+"census.json", SUPERVISION+"records.json")}
    require(all(doc["target_sha256"] == S["TARGET"] for doc in reports.values()), "prior binary")
    payload = json.loads(result["linked-comparison.json"])
    payload.update(ownership=owners, provenance=CLAIMS, earlier={})
    for record in payload["records"]:
        v = int(record["id"].rsplit("-", 1)[1], 16)
        w = owners[v]
        require(w["id"] == record["id"] and w["component"] == "foundation" and
                w["dependency"] == record["dependency"], "earlier registration")
        s, ptr = w["source"], w["relocations"]
        key, index, field = ptr["pointer"]
        require(key == "records" and field == "relocations" and w["evidence"] == ptr["path"], "prior pointer")
        rec = reports[w["evidence"]][key][index]
        n, off = record["length"], record["offset"]
        supervision = w["evidence"] == SUPERVISION+"records.json"
        require(supervision == (v in (0x15dfc00, 0x15f6680)), "supervision cohort")
        code = content[s["path"]]
        if supervision:
            require(s["encoding"] == "hex" and w["dependency"] == "rust-core", "sysroot section")
            code = bytes.fromhex(code.decode())
        else:
            require(s["encoding"] == "binary" and w["dependency"] == "vendored-crates" and
                    w["id"] == rec["id"], "same-extent census")
        prior = code[s["offset"]:s["offset"]+n]
        local = payload["sources"][str(v)]["offset"]
        compiler = result["compiler-code.bin"][local:local+n]
        native = result["linked-code.bin"][off:off+n]
        require(v == rec["start"] and v+n == w["end"] == rec["end"] and s["offset"] == rec["source_offset"] and
                digest(prior) == s["body_sha256"] == rec["source_body_sha256"] and
                digest(native) == w["target_body_sha256"] == rec["target_body_sha256"], "original body and extent")
        fields = rec[field]
        require([(f["offset"], f["kind"], f["addend"], f.get("width", 4)) for f in fields] ==
                [(f["offset"], f["kind"], f["addend"], 4) for f in record["fields"]], "original geometry")
        measured = measure(prior, native, [dict(f, width=4) for f in fields])
        saved = rec["comparison"] if supervision else rec
        require(all(saved[k] == measured[k] for k in ("raw_equal", "raw_equal_bytes", "relocation_qualified",
                                                      "equal_non_relocation_bytes")), "original comparison")
        if supervision:
            require([(f["offset"], f["destination"]) for f in rec["bindings"]] ==
                    [(f["offset"], f["destination"]) for f in record["fields"]], "earlier binding observations")
        placed = bytearray(prior)
        for f in record["fields"]:
            j = f["offset"]
            require(placed[j:j+4] == bytes(4), "prior relocation")
            struct.pack_into("<i", placed, j, f["destination"]-v-j+f["addend"])
        differences = [[i, x, y] for i, (x, y) in enumerate(zip(placed, native, strict=True)) if x != y]
        if n == 233:
            require([d[0] for d in differences] == list(range(100, 106)) and
                    prior[100:106] == bytes.fromhex("31d248875158") and
                    compiler[100:106] == bytes.fromhex("f048836158fd"), "earlier atomic release")
        else:
            require(not differences and prior == compiler, "same compiler example")
        payload["earlier"][str(v)] = dict(comparison=measured, after_sha256=digest(placed), differences=differences)
    result["linked-comparison.json"] = (json.dumps(payload, indent=2, sort_keys=True)+"\n").encode()
    return result


def compare(args):
    p = S["Placement"](args.build)
    facts = M["registry"](p, args)
    h = U["PRIMARY"]
    facts.update(finite_only=[], first_exact=[], fixed_only=[], internal=[], initial={}, expanded=[],
                 inputs={h: U["FILES"][h]}, groups={})
    for name, value in U["FILES"][h].items():
        path = args.prior / A["W20"] / "harness" / h / name
        require(digest(path.read_bytes()) == value, "compiler probe source")
    M["U"]["Q"]["global_slot"](p, "memcmp")
    table = J["locations"](p)
    members = methods(p, args.build / h, METHODS)
    owners, content = archive(args, members)
    compiled, controls, predicted = {}, set(), {}
    for key, (group, sites) in members.items():
        facts["groups"][key] = sites
        compiled[digest(group[2])] = group
        for v in sites:
            G["register"](p, v, group, facts, identifier=owners[v]["id"], dependency=owners[v]["dependency"])
    slots = T["pools"](p, args, facts)["9drop_slow"]
    require(len(slots) == 172 and all(p.got[q] not in p.rows for q in slots), "external release methods")
    for key, (group, sites) in members.items():
        first, choices, fields, labels, support = bindings(p, key, group, table, facts, slots)
        for v in sites:
            native = read(p.text, v, len(group[2]))
            pools = first
            if all(first.values()):
                try:
                    chosen, log = place(v, group, fields, first, native)
                except ValueError as exc:
                    require(str(exc).startswith(("tied scores at", "no solution at")), "initial placement")
                    facts["initial"][v] = dict(ordered=first, failure=str(exc))
            else:
                facts["initial"][v] = dict(ordered=first, failure="no compiler-compatible release")
            if v in facts["initial"]:
                facts["expanded"].append(v)
                pools = choices
                chosen, log = place(v, group, fields, pools, native)
            if not log["ordered"]:
                facts["fixed_only"].append(v)
            else:
                (facts["finite_only"] if log["baseline_bits"] else facts["first_exact"]).append(v)
            facts["trials"][v] = log
            links = []
            for ref, (j, k, a, name) in zip(group[3], fields, strict=True):
                q = chosen[name]
                link = F["field"](ref, labels[name], q, support[name])
                if len(pools[name]) > 1:
                    link["basis"] = "first" if not log["baseline_bits"] else "whole-body trial"
                    controls.add((v, j, next(t for t in pools[name] if t != q)))
                controls.add((v, j, q+8))
                links.append(link)
            predicted[v] = links, []
    return earlier(G["finish"](p, compiled, predicted, facts, controls), owners, content)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry", type=Path)
    parser.add_argument("build", type=Path)
    parser.add_argument("--prior", type=Path, default=PACKET.parent)
    parser.add_argument("--claims", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in compare(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift " + name)
        print(f"{digest(data)}  {name}")

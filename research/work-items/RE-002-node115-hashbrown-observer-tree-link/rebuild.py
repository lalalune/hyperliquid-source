"""Resolve four complete BTreeMap observer insert paths and their pair destructors."""
import argparse
from collections import defaultdict
import itertools
import json
from pathlib import Path
import runpy
import struct

PACKET = Path(__file__).resolve().parent
D = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-observer-cleanup-link/rebuild.py"))
L, G, Y, U, S, T, F, digest, read, require = (
    D[k] for k in ("L", "G", "Y", "U", "S", "T", "F", "digest", "read", "require")
)
H = L["H"]
CLEANUP = "22971b4ba9feef25b9a1812adb63655e5ae9b634f3edf3a24977790f8d34192a"
PREFIX = b"library/alloc/src/collections/btree/"


def corroborate(p, path, stamps, facts, compiled):
    raw, db = (path / "placed.bin").read_bytes(), (path / "comparison.json").read_bytes()
    require((digest(raw), digest(db)) == stamps and json.loads(db)["target_sha256"] == S["TARGET"],
            "previous partial evidence")
    facts["previous"] = stamps
    reports = {r["start"]: r for r in json.loads(db)["records"] if r["start"] in p.rows}
    for v, row in p.rows.items():
        key = row["source"]["body_sha256"]
        prior = p.reg[v]["source"]
        if prior["body_sha256"] == key:
            require(v not in reports, "no earlier substitution")
            continue
        r = reports[v]
        obj, t, code, refs = compiled[key]
        native = read(p.text, v, len(code))
        placed, trial = bytearray(code), bytearray(code)
        remaining = {f["offset"] for f in r["relocations"]}
        for (j, k, a, s), q in zip(refs, r["destinations"], strict=True):
            struct.pack_into("<i", trial, j, q-v-j+a)
            if j not in remaining:
                placed[j:j+4] = trial[j:j+4]
        off = r["source_offset"]
        require(r["id"] == row["id"] and r["unlinked_sha256"] == key and
                r["before_raw_equal_bytes"] == row["original_equal"] and r["trial_sha256"] == digest(trial) and
                r["source_body_sha256"] == prior["body_sha256"] == digest(placed) and
                off == prior["offset"] and placed == raw[off:off+len(code)], "prior and rejected operands")
        for tag, data in (("raw", placed), ("trial", trial)):
            require(r[tag+"_difference_offsets"] == [j for j, b in enumerate(data) if b != native[j]],
                    "previous mismatch positions")
        facts["prior_substitutions"].append(r)
    require(len(facts["prior_substitutions"]) == 10, "ten prior partials")


def members(p, path, facts, archive, source):
    groups, variants = {}, {}
    for mode in ("standard", "single"):
        files = sorted(o for o in (path / mode).glob("driver.*rcgu.o")
                       if o.name.split(".")[1].startswith(("probe", "guardenv", "std-", "alloc-", "core-")))
        p.symbols, _ = T["objects"](files)
        table = {T["report_name"](k): (x, y) for k, (x, y) in p.symbols.items() if y["st_info"]["type"] == "STT_FUNC"}
        for r in archive["records"]:
            n = r["end"]-r["start"]
            if r["variant"] != mode or not r["dependency"] or "observer" not in r["method"] or n not in (40, 411, 510, 753, 4373):
                continue
            v = r["start"]
            obj, t = table[T["report_name"](r["symbol"])]
            group, hits = G["section"](p, obj, t)
            code, refs = group[2:]
            key = digest(code)
            old = p.reg[v].get("prior_candidate", p.reg[v])["source"]
            off = r["source_offset"]
            require(v in hits and len(code) == n and r["target_body_sha256"] == p.reg[v]["target_body_sha256"] and
                    old["offset"] == off and code == source[off:off+n] and key == r["source_body_sha256"] ==
                    old["body_sha256"] and p.reg[v]["dependency"] == r["dependency"], "whole original member")
            require([(j, k, a) for j, k, a, s in refs] == [(q["offset"], q["kind"], q["addend"])
                    for q in r["relocations"]], "original relocation layout")
            G["register"](p, v, group, facts)
            facts["sources"][v].update(variant=mode, name=T["report_name"](t.name), candidates=hits)
            variants[v] = p.symbols
            groups[key] = group
    require(len(groups) == 5 and len(variants) == 15, "fifteen observer collection methods")
    return groups, variants


def constructor(p, archive):
    q = 0x1548bb0
    stores = {}
    for va, buf in archive["context"].items():
        a = int(va, 16)
        if q <= a < p.frames[q]:
            data = bytes.fromhex(buf)
            require(a+len(data) <= p.frames[q] and read(p.text, a, len(data)) == data, "constructor fields")
            stores[a] = buf
    require(q not in p.rows and p.frames[q] == q+909 and len(stores) == 5, "observer constructor")
    return dict(address=q, stores=stores, slot=p.slot_for(q))


def tree_paths(p, archive):
    bysize = lambda n: sorted(v for v, r in p.rows.items() if r["end"]-v == n)
    splits, pairs, inserts = map(bysize, (4373, 40, 510))
    lookups = sorted(bysize(411) + bysize(753))
    fmt = {}
    for r in archive["rechecked"]:
        if r["method"] == "bucket name Display":
            v = r["start"]
            require(v not in p.rows and p.frames[v] == r["end"] and digest(read(p.text, v, r["end"]-v)) ==
                    p.reg[v]["target_body_sha256"] == r["target_body_sha256"], "outside Display function")
            fmt[v] = r["source_body_sha256"]
    short = G["peer"](p, "timing-growth", D["TIMING"], lambda v, row: row["length"] == 144)
    long = G["peer"](p, "observer-cleanup", CLEANUP, lambda v, row: row["length"] == 188)
    require(len(short) == 9 and len(long) == 14 and len(fmt) == 4, "independent drop and display methods")
    insert_at = dict(zip(bysize(411), inserts, strict=True))
    paths = {}
    for lookup, display, split, pair in zip(lookups, sorted(fmt), splits, pairs, strict=True):
        insert = insert_at.get(lookup, lookup)
        paths[lookup] = dict(display=display, display_sha256=fmt[display], insert=insert, split=split, pair=pair,
                             local=L["nearest"](insert, short | long), shared=L["nearest"](pair, short | long))
    return paths, sorted(short | long)


def locations(p):
    table = defaultdict(list)
    for q, z in p.slots.items():
        if not (p.base <= z < p.base+len(p.ro) and
                p.relro["sh_addr"] <= q <= p.relro["sh_addr"]+p.relro["sh_size"]-24):
            continue
        _, n, line, col = struct.unpack("<QQII", read(p.relro, q, 24))
        if n > 240:
            continue
        name = p.ro[z-p.base:z-p.base+n]
        if PREFIX in name:
            table[name[name.index(PREFIX):], line, col].append(q)
    return table


def constants(p, obj, ref, table):
    j, k, a, s = ref
    x, y = p.resolve(obj, s)
    sec = x.get_section(y["st_shndx"])
    require(k == 2 and a == -4, "constant PC32")
    if sec.name.startswith(".rodata"):
        raw = sec.data()[y["st_value"]:]
        require(len(raw) in (16, 32, 40, 48, 53), "complete string or message")
        choices = []
        offset = p.ro.find(raw)
        while offset >= 0:
            choices.append(p.base+offset)
            offset = p.ro.find(raw, offset+1)
        require(choices, "matching literal")
        return choices, "literal", raw.hex()
    path, line, col = S["R"]["source_location"](x, y)
    name = path[path.index(PREFIX):]
    opts = sorted(table[name, line, col])
    require(opts, "matching BTreeMap location")
    return opts, "location", dict(path=name.decode(), line=line, column=col)


def edges(p, group, plan, facts, table):
    obj, t, code, refs = group
    n = len(code)
    result = []
    for ref in refs:
        j, k, a, s = ref
        if k == 2 and "Display" not in s.name:
            opts, role, support = constants(p, obj, ref, table)
            target = opts[0] if len(opts) == 1 else None
        elif k == 9 and "guardenv6create" in s.name:
            target = facts["constructor"]["slot"]
            opts, role, support = [target], "GOT", facts["constructor"]
        else:
            opts, role, support = Y["options"](p, obj, ref, {})
            if len(opts) == 1:
                target = opts[0]
            elif "Display" in s.name:
                require(support["compiler"] == plan["display_sha256"], "same display specialization")
                target = plan["display"]
            elif n == 411 and j == 294:
                target = plan["insert"]
            elif (n, j) in ((510, 98), (753, 339)):
                target = plan["split"]
            elif n == 4373 and j == 4283:
                target = plan["pair"]
            else:
                require(k == 4 and support["size"] == 144, "observer destructor")
                opts = facts["cleanup_choices"]
                target = plan["local" if (n, j) in ((510, 472), (753, 712)) else "shared"]
                support = dict(compiler=support["compiler"], candidates=opts)
        require(target is None or target in opts, "candidate identity")
        result.append((ref, target, opts, role, support))
    return result


def link(p, v, group, fields, facts, controls):
    # Search full-body hypotheses. A location or literal selects the
    # nearest copy of every other compiler constant of the same kind.
    ranges = {}
    for ref, dst, opts, role, support in fields:
        if dst is None:
            ranges.setdefault(role, opts)
    trials, winners = [], []
    for proposal in itertools.product(*ranges.values()):
        bases = dict(zip(ranges, proposal, strict=True))
        raw, links = bytearray(group[2]), []
        for ref, dst, opts, role, support in fields:
            j, k, a, s = ref
            if dst is None:
                dst = min(opts, key=lambda q: (abs(q-bases[role]), q))
            f = F["field"](ref, role, dst, support)
            if len(opts) > 1:
                f["basis"] = "whole-body trial" if role in ("location", "literal") else "observer path"
            links.append(f)
            struct.pack_into("<i", raw, j, dst-v-j+a)
        sha = digest(raw)
        trials.append(dict(bases=bases, sha256=sha))
        if sha == p.rows[v]["target_body_sha256"]:
            winners.append(links)
    require(len(winners) == 1, f"unique hypothesis at {v:#x} among {len(trials)}")
    facts["trials"][v] = trials
    for f, (_, _, opts, _, _) in zip(winners[0], fields, strict=True):
        controls.update((v, f["offset"], q) for q in opts if q != f["destination"])
    return winners[0], []


def compare(args):
    p = S["Placement"](args.build)
    facts = U["registry"](p, args)
    p.alloc_error = U["anchor"](p, "alloc::alloc::handle_alloc_error")
    archive, source = D["foundation"](args)
    compiled, variants = members(p, args.build, facts, archive, source)
    corroborate(p, args.prior / H["EARLIER"], (H["PLACED"], H["DETAIL"]), facts, compiled)
    paths, drops = tree_paths(p, archive)
    facts.update(paths=paths, constructor=constructor(p, archive), cleanup_choices=drops, cleanup=CLEANUP,
                 timing=D["TIMING"], foundation=L["FOUNDATION_STAMPS"], sources_sha256=D["SOURCES"], trials={})
    table = locations(p)
    controls, predicted = set(), {}
    for lookup, plan in paths.items():
        for v in sorted({lookup, plan["insert"], plan["split"], plan["pair"]}):
            p.symbols = variants[v]
            group = compiled[p.rows[v]["source"]["body_sha256"]]
            operands = edges(p, group, plan, facts, table)
            predicted[v] = link(p, v, group, operands, facts, controls)
    require(set(predicted) == set(p.rows), "all tree paths")
    return G["finish"](p, compiled, predicted, facts, controls)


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

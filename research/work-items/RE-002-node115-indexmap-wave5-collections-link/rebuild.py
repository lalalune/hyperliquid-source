"""Resolve Wave 5 map and raw table methods from the collections probe."""
import argparse
import json
from pathlib import Path
import runpy
import struct

PACKET = Path(__file__).resolve().parent
U = runpy.run_path(str(PACKET.parent / "RE-002-node115-indexmap-h2-vendor-link/rebuild.py"))
M = runpy.run_path(str(PACKET.parent / "RE-002-node115-indexmap-wave21-map-link/rebuild.py"))
K, W, Q, J, R, S, T, F, digest, fields, read, require = (
    U[k] for k in ("K", "W", "Q", "J", "R", "S", "T", "F", "digest", "fields", "read", "require")
)
LANE = "w5_alloc_collections"
LOCK = "1c5854a3983ffe830a2ae12d8d7b7e5efd62830c505488dd7b5940340b8dbc48"


def members(p, directory, lane, requests, facts):
    prefixes = (lane, "hashbrown-", "indexmap-", "std-", "core-", "alloc-", "serde_json-", "foldhash-", "http-")
    paths = sorted(f for f in sorted((directory / lane / W["I"]["DEPS"]).glob(lane+"-*.rcgu.o"))
                   if f.name.split(".")[1].startswith(prefixes) and f.read_bytes()[:4] == b"\x7fELF")
    p.symbols, _ = T["objects"](paths)
    return U["materialize"](p, requests, facts)


def empty(p, x, y):
    off, kind, add, symbol = fields(x, y)[0]
    pos = symbol["st_value"]
    control = x.get_section(symbol["st_shndx"]).data()[pos:pos+symbol["st_size"]]
    require((off, kind, add) == (0, 1, 0) and len(fields(x, y)) == 1 and control == b"\xff"*16 and
            x.get_section(y["st_shndx"]).data() == bytes(32), "table and control bytes")
    hits = [q for q, a in p.slots.items() if p.relro["sh_addr"] <= q <= p.relro["sh_addr"]+p.relro["sh_size"]-32
            and 0 <= a-p.base < len(p.ro)-16 and p.ro[a-p.base:a-p.base+16] == control and
            read(p.relro, q, 32) == bytes(32) and all(q+j not in p.slots for j in (8, 16, 24))]
    require(len(hits) == 62, "shared control tables")
    return sorted(hits)


def jump_table(p, x, y, v):
    table = fields(x, y)
    require(len(table) == 6 and all(k == 2 and 0 <= a-j < p.frames[v]-v for j, k, a, s in table),
            "six in-function jumps")
    for j, _, _, s in table:
        require(digest(x.get_section(s["st_shndx"]).data()) == p.rows[v]["source"]["body_sha256"],
                "table destination section")
    candidates = []
    for i in range((-p.base) % 4, len(p.ro)-24, 4):
        base = p.base+i
        if struct.unpack_from("<i", p.ro, i)[0]+base != v+table[0][2]:
            continue
        if all(struct.unpack_from("<i", p.ro, i+j)[0] == v+a-j-base for j, _, a, s in table):
            candidates.append(base)
    dst, = candidates
    return dst, [a-j for j, k, a, s in table]


def find(p, v, code):
    ops = [(i.mnemonic, i.op_str) for i in p.md.disasm(code, 0)]
    require(("shl", "rsi, 5") in ops and ("shl", "r8, 5") in ops, "32-byte removal")
    options = []
    for q, end in p.frames.items():
        if q in p.rows or not 256 <= end-q <= 384 or abs(q-v) > 131072:
            continue
        ops = [(i.mnemonic, i.op_str) for i in p.md.disasm(read(p.text, q, end-q), q)]
        if ("lea", "rdi, [rbx*8]") in ops and ("shl", "rbx, 3") in ops:
            options.append(q)
    candidates = []
    for q in options:
        ops = [(i.mnemonic, i.op_str) for i in p.md.disasm(read(p.text, q, p.frames[q]-q), q)]
        if ("shl", "rdi, 5") in ops and ("lea", "rdi, [rdi + rdi*4]") not in ops:
            candidates.append(q)
    selected, = candidates
    return selected, sorted(options)


def callee(p, obj, s, v, code, facts):
    x, y = p.resolve(obj, s)
    sec = x.get_section(y["st_shndx"])
    layout = [(u, h, b, 4) for u, h, b, _ in fields(x, y)]
    choices = J["compatible"](p, sec.data(), layout)
    if choices:
        dst = min(choices, key=lambda q: abs(q-v))
    elif "4find" in sec.name:
        dst, choices = find(p, v, code)
    else:
        require(len(sec.data()) == 424, "different recursive clone")
        refs = [(q, fn) for q, fn, t in facts["outside"] if t == v]
        (site, fn), = refs
        siblings = [d for j, d in p.inspect(fn)[0] if p.frames[d]-d == 723]
        peer, = siblings
        dst, = set(d for u in [peer] for j, d in p.inspect(u)[0] if p.frames[d]-d == 424)
        require(dst in {d for j, d in p.inspect(fn)[0]}, "shared caller confirms recursive clone")
        facts["recursive"] = dict(site=site, parent=fn, peer=peer, selected=dst)
    return dst, choices, dict(compiler=digest(sec.data()), size=len(sec.data()), observed=p.frames[dst]-dst)


def compare(args):
    p = S["Placement"](args.build)
    inputs = {LANE: (U["WAVE"], U["CENSUS"], U["ARCHIVE"], LOCK)}
    requests, facts = U["vendor"](p, args.registry.read_bytes(), inputs, lambda w: w["crate"] in ("indexmap", "hashbrown"))
    require(len(p.rows) == 6, "partial collections windows")
    compiled = members(p, args.build, LANE, requests[LANE], facts)
    p.excluded = set(p.rows)
    K["U"]["U"]["outside"](p)
    p.starts = sorted(p.frames)
    labels, _, _ = S["external_refs"](p.text, p.rows, set())
    desc = W["I"]["locations"](p)
    facts["outside"] = Q["H"]["outside"](p, set(p.rows))
    facts["witnesses"] = {}
    controls, predicted = set(), {}
    for v, row in sorted(p.rows.items()):
        obj, t, code, refs = compiled[row["source"]["body_sha256"]]
        anchor = facts["witnesses"][v] = W["witness"](p, labels, desc, v, R["RAW"])
        links, messages = [], []
        for ref in refs:
            j, k, a, s = ref
            choices = []
            if s.name in p.imports or "panicking" in s.name or "handle_alloc_error" in s.name:
                f = R["static_link"](p, obj, ref, {})
            elif k == 9:
                _, y, hits = p.function(obj, s)
                dst, = hits
                f = F["field"](ref, "GOT", p.slot_for(dst), dst)
            elif k == 4:
                dst, choices, support = callee(p, obj, s, v, code, facts)
                f = F["field"](ref, "callee", dst, support)
                f["basis"] = "outside"
            elif k == 2:
                x, y = p.resolve(obj, s)
                sec = x.get_section(y["st_shndx"])
                if sec.name.startswith(".data.rel.ro") and sec["sh_size"] == 24:
                    path, line, col = S["R"]["source_location"](x, y)
                    key, = [name for name in R["PATHS"] if path.endswith(name)]
                    choices = [q for q, tag in desc.items() if tag == (key, line, col)]
                    addr = min(choices, key=lambda q: abs(q-anchor["descriptor"]))
                    f = F["field"](ref, "location", addr, R["display"]((key, line, col)))
                    f["basis"] = "nearest"
                elif sec.name.startswith(".data.rel.ro") and sec["sh_size"] == 32:
                    choices = empty(p, x, y)
                    addr = min(choices, key=lambda q: abs(q-anchor["descriptor"]))
                    f = F["field"](ref, "empty", addr, p.slots[addr])
                    f["basis"] = "nearest"
                elif sec.name == ".rodata.cst16":
                    f = M["vector"](p, obj, ref)
                elif sec["sh_size"] == 24:
                    addr, offsets = jump_table(p, x, y, v)
                    f = F["field"](ref, "jump table", addr, offsets)
                else:
                    raw, choices = p.literal(x, y)
                    messages.append((ref, raw, choices))
                    continue
            else:
                raise ValueError("unhandled relocation")
            controls.update((v, j, q) for q in choices if q != f["destination"])
            links.append(f)
        for ref, raw, choices in messages:
            j = ref[0]
            loc, = [f["destination"] for f in links if f["offset"] == j+7 and f["role"] == "location"]
            pairs = [(q, i) for q in choices for i in labels[q] if i+7 in labels[loc]]
            evidence = dict(text=raw.decode(), descriptor=loc)
            nearest, _ = S["closest_reference"](labels, choices, v)
            evidence["nearest"] = nearest
            if pairs:
                addr, = set(q for q, _ in pairs)
                evidence["sites"] = sorted(i for _, i in pairs)
                basis = "paired external reference"
            else:
                require(not labels[loc], "missing external descriptor")
                unseen = [q for q in choices if not labels[q]]
                if len(unseen) == 1:
                    addr, = unseen
                    basis = "sole unseen copy"
                else:
                    near, = [f["destination"] for f in links if f["role"] == "message" and f["offset"] < j
                             and f["basis"] == "paired external reference"]
                    addr = min(unseen, key=lambda q: abs(q-near))
                    basis = "nearest unseen copy"
            f = F["field"](ref, "message", addr, evidence)
            f["basis"] = basis
            links.append(f)
            controls.update((v, j, q) for q in choices if q != addr)
        predicted[v] = sorted(links, key=lambda f: f["offset"]), []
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

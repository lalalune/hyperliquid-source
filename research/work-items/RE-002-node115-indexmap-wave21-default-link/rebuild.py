"""Rebuild Wave 21 or_default entry wrappers and the RandomState relocation."""
import argparse
import json
from pathlib import Path
import runpy
import struct

PACKET = Path(__file__).resolve().parent
O = runpy.run_path(str(PACKET.parent / "RE-002-node115-indexmap-wave21-unique-link/rebuild.py"))
L = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-lru-link/rebuild.py"))
K, W, Q, J, R, S, T, F, digest, fields, read, require = (
    O[k] for k in ("K", "W", "Q", "J", "R", "S", "T", "F", "digest", "fields", "read", "require")
)
ENTRY = b"/z_vendor/indexmap/src/map/core/entry.rs"


def locations(p):
    result = []
    for q, z in p.slots.items():
        if not p.relro["sh_addr"] <= q <= p.relro["sh_addr"] + p.relro["sh_size"] - 24:
            continue
        _, n, line, col = struct.unpack("<QQII", read(p.relro, q, 24))
        if n < 256 and (line, col) == (202, 26) and p.ro[z-p.base:z-p.base+n].endswith(ENTRY):
            result.append(q)
    require(len(result) == 4, "four copies of the occupied entry location")
    return sorted(result)


def adjacent(p, runs):
    slots = {e["reserve"] for e in runs[0]["events"].values()}
    out = {}
    for slot in slots:
        for u in p.indirect[slot]:
            if not 900 <= p.frames[u]-u <= 1200:
                continue
            direct, indirect, locs, info = p.inspect(u)
            pair = [q for j, q in indirect if q in {slot, slot-8}]
            if pair != [slot, slot-8] or len(locs) < 5:
                continue
            widths = [int(i.op_str[5:], 0) for i in p.md.disasm(read(p.text, u, p.frames[u]-u), u)
                      if i.mnemonic == "mov" and i.op_str.startswith("r9d, ")]
            if len(widths) != 2 or widths[0] != widths[1]:
                continue
            out[u] = dict(info, pair=pair, width=widths[0], direct=direct)
    return out


def insertion(p, v, options, obj, refs):
    ref, = [ref for ref in refs if ref[1] == 4 and "insert_unique" in ref[3].name]
    x, y = p.resolve(obj, ref[3])
    sec = x.get_section(y["st_shndx"])
    ops = p.md.disasm(sec.data(), 0)
    width, = {int(i.op_str[5:], 0) for i in ops if i.mnemonic == "mov" and i.op_str.startswith("r9d, ")}
    choices = [u for u in sorted(options) if options[u]["width"] == width]
    marker, caller, dest = min(p.anchors, key=lambda q: abs(q[0]-v))
    near = min(choices, key=lambda q: abs(q-dest))
    candidates = [q for q in choices if abs(q-near) < 16384]
    sites = []
    if len(candidates) > 1:
        sites = Q["H"]["outside"](p, set(candidates))
        candidates = sorted(set(candidates)-{dst for site, fn, dst in sites})
    selected, = candidates
    return dict(compiler=digest(sec.data()), length=len(sec.data()), width=width, choices=choices, sites=sites,
                selected=selected, anchor=[marker, caller, dest], nearest=min(choices, key=lambda q: abs(q-v)))


def random_state(p, v, obj, refs, facts):
    ref, = [r for r in refs if "get_or_init_slow" in r[3].name]
    hits = sorted(p.function(obj, ref[3])[2])
    outside = Q["H"]["outside"](p, set(hits))
    witnesses = []
    for call, fn, dst in sorted(outside, key=lambda q: abs(q[0]-v))[:3]:
        require(fn not in p.rows, "outside TLS user")
        ins = list(p.md.disasm(read(p.text, fn, p.frames[fn]-fn), fn))
        probe = []
        for i, j in zip(ins, ins[1:]):
            if i.mnemonic == "mov" and ", 0xffff" in i.op_str and j.mnemonic == "cmp":
                reg, immediate = i.op_str.split(", ")
                if j.op_str == "byte ptr fs:["+reg+" + 0x10], 0":
                    probe.append([i.address, int(immediate, 0)-(1<<64)])
        event, = probe
        witnesses.append(dict(caller=fn, call=call, target=dst, load=event))
    offset, = {q["load"][1] for q in witnesses}
    target, = {q["target"] for q in witnesses}
    tls, = [r for r in refs if r[1] == 22]
    require(tls[:3] == (81, 22, -4) and "RandomState3new4KEYS" in tls[3].name, "RandomState TLS slot")
    details = dict(displacement=offset, witnesses=witnesses, slot=T["report_name"](tls[3].name),
                   slow=target, candidates=hits, rewrite="GOTTPOFF IE to LE")
    facts["tls"] = details
    return details


def compile_all(p, args, programs, facts):
    prog, = programs
    records = programs[prog]
    special, = [v for v, (w, body) in records.items() if len(body) == 403]
    regular = {prog: {v: r for v, r in records.items() if v != special}}
    group, = W["compiler"](p, args, regular, facts)
    w, code = records[special]
    o, t = next((o, t) for name, (o, t) in p.symbols.items() if T["report_name"](name) == w["source_symbol"])
    require(o.get_section(t["st_shndx"]).data() == code and t["st_size"] == 403 and not t["st_value"],
            "complete compiler body")
    refs = fields(o, t)
    require([(j, k, a, 4) for j, k, a, _ in refs] ==
            [(r["offset"], r["kind"], r["addend"], r["width"]) for r in w["relocations"]]
            and all(code[j:j+4] == bytes(4) for j, k, a, _ in refs), "relocations")
    require(code[78:85] == bytes.fromhex("4c8b3d00000000"), "initial exec mov through GOT")
    group[special] = o, t, code, refs
    return group, special


def adapt(p, special, compiled, facts):
    # The census records the original bytes. Apply the local-exec relaxation
    # before scoring ordinary four-byte PC-relative fields.
    r = p.rows[special]
    key = r["source"]["body_sha256"]
    obj, t, code, refs = compiled[key]
    tls = facts["tls"]
    offset = tls["displacement"]
    out = code[:78] + bytes.fromhex("49c7c7") + struct.pack("<i", offset) + code[85:]
    require(special in J["compatible"](p, out, [(j, k, a, 4) for j, k, a, _ in refs if k != 22]),
            "relaxed compiler compatibility")
    require(struct.pack("<i", offset+8) != read(p.text, special+81, 4), "shifted TLS control")
    require(sum(a == b for a, b in zip(code, read(p.text, special, len(code)))) == r["original_equal"],
            "original bytes")
    require(out[78:81] != code[78:81] and len(out) == len(code), "instruction rewrite")
    tls.update(original=r["original_equal"], relaxed=digest(out), replacement=out[78:85].hex())
    r["original_equal"] += sum(x != y for x, y in zip(code, out))
    compiled[key] = obj, t, out, [ref for ref in refs if ref[1] != 22]

def nearby_cleanup(p, tls, nested):
    user = tls["witnesses"][0]["caller"]
    targets = [dst for j, dst in p.inspect(user)[0] if p.frames[dst]-dst in range(200, 400)]
    options = []
    for v in p.by_length[172]:
        if min(abs(v-dst) for dst in targets) >= 32768 or v in p.rows:
            continue
        ops = [(i.mnemonic, i.op_str) for i in p.md.disasm(read(p.text, v, 172), v)]
        if ops.count(("shl", "rsi, 5")) == 2 and ("mov", "rsi, qword ptr [rdi + 0x20]") in ops:
            options.append(v)
    users = Q["H"]["outside"](p, set(options))
    uses = [(site, fn, t) for site, fn, t in users if tls["slow"] in {dst for _, dst in p.inspect(fn)[0]}]
    associated, = {t for _, _, t in uses}
    addr, = set(options) - {associated}
    require(any(dst == addr for _, _, dst in users), "outside plain map cleanup")
    return addr, options + [nested], dict(rejected_tls=associated, calls=users, tls=uses)

def compare(args):
    p = S["Placement"](args.build)
    reg, programs, facts = W["prepare"](p, args, lambda w: "10or_default" in w["source_symbol"])
    require(len(p.rows) == 9, "nine entry wrappers")
    runs, tables = K["outside_runs"](p, O["reserve_roles"]())
    p.md.detail = True
    pool = facts["pool"] = adjacent(p, runs)
    p.anchors = Q["H"]["outside"](p, set(pool))
    labels, _, _ = S["external_refs"](p.text, p.rows, set())
    desc = locations(p)
    group, special = compile_all(p, args, programs, facts)
    alternatives, predicted, compiled = set(), {}, {}
    for v, (obj, t, code, refs) in sorted(group.items()):
        compiled[digest(code)] = obj, t, code, refs
        selected = insertion(p, v, pool, obj, refs)
        addr, site = S["closest_reference"](labels, desc, v)
        facts["witnesses"][v] = dict(location=addr, site=site, insertion=selected)
        dst = selected["selected"]
        if v == special:
            tls = random_state(p, v, obj, refs, facts)
        links = []
        for ref in refs:
            j, k, a, s = ref
            choices = []
            if k == 22:
                continue
            if s.name in p.imports or "panicking" in s.name:
                f = R["static_link"](p, obj, ref, {})
            elif k == 2:
                x, y = p.resolve(obj, s)
                sec = x.get_section(y["st_shndx"])
                if sec["sh_size"] == 32:
                    choices = L["empty"](p, x, y)
                    facts["rejected_empty"] = min(choices, key=lambda q: abs(q-addr))
                    user = tls["witnesses"][0]["caller"]
                    targets = {i.address+i.size+i.operands[1].mem.disp for i in p.md.disasm(
                        read(p.text, user, p.frames[user]-user), user) if i.mnemonic == "movups" and "rip" in i.op_str}
                    q, = [q for q in choices if q in targets and q+16 in targets]
                    f = F["field"](ref, "empty table", q, p.slots[q])
                else:
                    path, line, col = S["R"]["source_location"](x, y)
                    require(path.endswith(b"/indexmap-2.7.1/src/map/core/entry.rs") and
                            (line, col) == (202, 26), "entry coordinate")
                    choices = desc
                    f = F["field"](ref, "location", addr, site)
                f["basis"] = "outside" if sec["sh_size"] == 32 else "nearest"
            elif "insert_unique" in s.name:
                choices = selected["choices"]
                f = F["field"](ref, "insert_unique", dst, selected["compiler"])
                f["basis"] = "stride"
            elif "get_or_init_slow" in s.name:
                choices = tls["candidates"]
                f = F["field"](ref, "slow", tls["slow"], tls["witnesses"])
                f["basis"] = "outside"
            else:
                require(v == special and k == 4, "special cleanup")
                tail = [(j, q) for j, q in pool[dst]["direct"] if j >= p.frames[dst]-dst-64]
                drop, = {q for _, q in tail}
                nested, = p.inspect(drop)[0]
                local, choices, uses = nearby_cleanup(p, tls, nested[1])
                x, y = p.resolve(obj, s)
                sec = x.get_section(y["st_shndx"])
                require(len(sec.data()) == 124 and ("shl", "rsi, 5") in
                        [(i.mnemonic, i.op_str) for i in p.md.disasm(sec.data(), 0)], "32-byte compiler layout")
                f = F["field"](ref, "cleanup", local, dict(outer=tail, rejected_nested=nested, uses=uses))
                f["basis"] = "outside"
            alternatives.update((v, j, q) for q in choices if q != f["destination"])
            links.append(f)
        predicted[v] = links, []
    adapt(p, special, compiled, facts)
    result = Q["finish"](p, compiled, predicted, facts, alternatives)
    report = json.loads(result["linked-comparison.json"])
    entry, = [r for r in report["records"] if r["id"] == p.rows[special]["id"]]
    entry["before_raw_equal_bytes"] = tls["original"]
    entry["relaxation"] = dict(offset=81, kind=22, addend=-4, control_shift=8, **tls)
    report["relocations"] = dict(pc_relative=sum(len(r["fields"]) for r in report["records"]), tls=1)
    result["linked-comparison.json"] = (json.dumps(report, indent=2, sort_keys=True)+"\n").encode()
    return result

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry", type=Path)
    parser.add_argument("wave", type=Path)
    parser.add_argument("build", type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in compare(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift " + name)
        print(f"{digest(data)}  {name}")

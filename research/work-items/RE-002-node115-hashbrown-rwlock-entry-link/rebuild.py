"""Resolve the ReadSite entry and the blocked-writer delay caller without reading their displacements."""
import argparse
import json
from pathlib import Path
import runpy
import struct

PACKET = Path(__file__).resolve().parent
B = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-thinlto-capacity-link/rebuild.py"))
K, W, Q, J, R, S, T, F, digest, fields, read, require = (
    B[k] for k in ("K", "W", "Q", "J", "R", "S", "T", "F", "digest", "fields", "read", "require")
)
BASE = "b664c6c5b8d1750d428b979a43bc944dc346e13917915574980f23d9be204bd9"
RW = "RE-012-i3911-rwlock-delay-entry"
STAMPS = {
    "Cargo.toml": "f0c8f3195f0c475f33a35d3168028c6392c975fa414f7f91328a8ccbcf2d2b21",
    "Cargo.lock": "1a87e5177a54db427779180f42dce73f4fa8b2ab0a8f56f1bfaac67e2d2b1167",
    "src/lib.rs": "05b9abfb76492cc32a5b19642833d062579fdeb7b10698833f500393e153bac0",
    "bodies.bin": "367b9c910f5531a38fc2abeca2962e16f066e04db544225d0451b4067fc83222",
    "records.json": "c6738c738cc3b0d450a7c8c3183a6f3be292f0987bc45655d518e71724a7e958",
}


def registry(p, args):
    raw = args.registry.read_bytes()
    require(digest(raw) == BASE, "pinned registry")
    p.reg = {r["start"]: r for r in json.loads(raw)["windows"] if r["target"] == "node115"}
    p.md = W["capstone"].Cs(W["capstone"].CS_ARCH_X86, W["capstone"].CS_MODE_64)
    p.rows, p.got_options, p.starts = {}, {}, sorted(p.frames)
    W["A"]["imports"](p)
    Q["global_slot"](p, "bcmp")
    return dict(baseline_sha256=BASE, excluded=[], sources={}, prior_substitutions=[])


def outside(p):
    p.omit = p.excluded = set(p.rows)
    K["U"]["U"]["outside"](p)


def anchor(p, name):
    q, = [v for v, r in p.reg.items() if name in r["label"] and r["source"]["body_sha256"] == r["target_body_sha256"]]
    r = p.reg[q]
    require(p.frames[q] == r["end"] and q not in p.rows and
            digest(read(p.text, q, r["end"]-q)) == r["target_body_sha256"], "outside exact anchor")
    return q


def member(p, d, blob, obj, t, facts):
    v, off = d["start"], d["source_offset"]
    r = p.reg[v]
    n, key = r["end"]-v, d["source_body_sha256"]
    raw = obj.get_section(t["st_shndx"]).data()
    refs = fields(obj, t)
    native = read(p.text, v, n)
    layout = [(q["offset"], q["kind"], q["addend"], 4) for q in d["relocations"]]
    require(d["end"] == p.frames[v] == r["end"] and n == t["st_size"] == len(raw) and not t["st_value"]
            and r["source"]["body_sha256"] == key == digest(raw) and blob[off:off+n] == raw
            and r["target_body_sha256"] == d["target_body_sha256"] == digest(native)
            and layout == [(j, k, a, 4) for j, k, a, s in refs]
            and all(raw[j:j+4] == bytes(4) for j, k, a, s in refs)
            and v in J["compatible"](p, raw, layout), "complete source and FDE")
    count = sum(x == y for x, y in zip(raw, native, strict=True))
    facts["sources"][v] = dict(sha256=key, member=obj.filename, name=t.name, offset=off, before=count)
    if key == digest(native):
        facts["excluded"].append(v)
    else:
        p.rows[v] = dict(r, alternate_id=r["id"], original_equal=count, dependency=r.get("dependency"))
    return obj, t, raw, refs


def mutex(p, facts, recorder):
    unlock = anchor(p, "parking_lot9raw_mutex8RawMutex11unlock_slow")
    unlock_slot = p.slot_for(unlock)
    successor, = [v for v in p.frames if v == (p.frames[unlock]+15)&~15]
    lock_slot = p.slot_for(successor)
    uses = B["users"](p, {unlock_slot})
    nearest = sorted({fn for fn, site, slot in uses}, key=lambda q: abs(recorder-q))[:3]
    proof = []
    for q in nearest:
        calls = [(j, dst) for j, dst in p.inspect(q)[1] if dst in (unlock_slot, lock_slot)]
        require({dst for j, dst in calls} == {unlock_slot, lock_slot}, "outside mutex pair")
        proof.append(dict(va=q, calls=calls))
    facts["mutex"] = dict(unlock=unlock, lock=successor, uses=proof)
    return lock_slot, unlock_slot


def compare(args):
    p = S["Placement"](args.build)
    facts = registry(p, args)
    path = args.prior / RW
    require(all(digest((path / name).read_bytes()) == expected for name, expected in STAMPS.items()), "published source")
    facts["inputs"] = STAMPS
    body = (path / "bodies.bin").read_bytes()
    rows = json.loads((path / "records.json").read_bytes())["records"]
    files = sorted(f for f in sorted(args.build.glob("*.rcgu.o")) if f.name.startswith(("rwlock_delay_entry_115-", "parking_lot-")))
    p.symbols, _ = T["objects"](files)
    compiled = {}
    for r in rows:
        v = r["start"]
        require(r["id"] == p.reg[v]["id"], "registered method")
        obj, t = p.symbols[r["symbol"]]
        group = member(p, r, body, obj, t, facts)
        compiled[digest(group[2])] = group
    outside(p)
    recorder, = [v for v, r in p.rows.items() if r["dependency"] is None]
    entry, = [v for v, r in p.rows.items() if r["dependency"] == "rust-std"]
    h, = facts["excluded"]
    sites = Q["H"]["outside"](p, {h})
    growth, = {fn for _, fn, _ in sites}
    require(len(sites) == 2 and p.frames[growth]-growth == 1731, "two external calls to the unique key hash")
    facts["growth"] = dict(hash=h, slot=p.slot_for(growth), sites=sites)
    lock, unlock = mutex(p, facts, recorder)
    panics = anchor(p, "4core9panicking16panic_in_cleanup")
    controls, predicted = set(), {}
    for v, r in sorted(p.rows.items()):
        obj, t, raw, refs = compiled[r["source"]["body_sha256"]]
        links = []
        for ref in refs:
            j, k, a, s = ref
            choices = []
            if s.name in p.imports:
                f = R["static_link"](p, obj, ref, {})
                choices = [p.imports["_rjem_malloc"]]
            elif "panic_in_cleanup" in s.name:
                f = F["field"](ref, "panic", p.slot_for(panics), panics)
                choices = [unlock]
            else:
                x, y = p.resolve(obj, s)
                sec = x.get_section(y["st_shndx"])
                data = sec.data()
                if k == 2:
                    require(data == struct.pack("<d", float(1 << 64)), "unsigned conversion threshold")
                    pos = -1
                    while (pos := p.ro.find(data, pos+1)) >= 0:
                        if not (pos+p.base) % 8:
                            choices.append(pos+p.base)
                    dst, = [q for q in choices if q+8 not in choices and q-8 not in choices]
                    f = F["field"](ref, "isolated f64", dst, data.hex())
                elif k == 4:
                    target = entry if v == recorder else h
                    require(data == compiled[p.reg[target]["source"]["body_sha256"]][2], "member call")
                    f = F["field"](ref, "callee", target, digest(data))
                    choices = [entry, h]
                else:
                    require(k == 9, "indirect call")
                    hits = J["compatible"](p, data, [(u, b, c, 4) for u, b, c, _ in fields(x, y)])
                    require(not hits, "unmatched helper specialization")
                    if "reserve_rehash" in sec.name:
                        dst = p.slot_for(growth)
                    elif "unlock_slow" in sec.name:
                        dst = unlock
                    else:
                        require("lock_slow" in sec.name, "lock call")
                        dst = lock
                    f = F["field"](ref, "GOT", dst, dict(compiler=digest(data), length=len(data),
                                                          resolved=p.got[dst], observed=p.frames[p.got[dst]]-p.got[dst]))
                    f["basis"] = "outside"
                    choices = [lock, unlock, p.slot_for(growth)]
            controls.update((v, j, q) for q in choices if q != f["destination"])
            links.append(f)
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

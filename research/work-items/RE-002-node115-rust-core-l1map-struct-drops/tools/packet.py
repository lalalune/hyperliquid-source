"""Write and check an evidence packet of compiled functions matched with node 115.

packet.py PACKET --write --objects DIR [--lib DIR ...]   match, then write bodies.bin, records.json and the shard
packet.py PACKET --rebuild --objects DIR                 the compiled functions must equal bodies.bin again
packet.py PACKET --check                                 compare bodies.bin with the target, offline, with controls

PACKET/packet.json: id_prefix, shard, component, dependency, source_kind, min_bytes, symbol (substring of the
mangled name), label, types (probe type name -> description of the layout it reproduces). Nothing is executed.

Each relocation field gets one outcome. equal: the probe callee or data equals node bytes at the destination.
stand-in: the probe calls a stand-in named n115_<address>; detail says whether the destination (through its
GOT slot for a call through memory) is that address. registered: the probe callee is a standard library
function whose node copy at the destination is already a registered window with the same function name.
"""
import argparse, collections, hashlib, json, re, struct, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from relnode import ROOT, Node
from relobj import members, strip
from byte_progress import compare, load_registry

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
sha = lambda b: hashlib.sha256(b).hexdigest()


def need(ok, why):
    if not ok:
        raise SystemExit("FAIL: " + why)


def explain(h, node, reg, any_registered=False):
    """Outcomes for every relocation field of a hit, or None when one is not accounted for."""
    out = []
    for r in h["resolution"]:
        r_detail = r["detail"]; r = dict(r); d = r["field_target"]; d = node.ptr.get(d, d) if isinstance(d, int) else d
        m = re.search(r"n115_([0-9a-f]+)", r["symbol"] or "")
        if r["outcome"] == "equal":
            pass
        elif m:
            want = int(m.group(1), 16); w = reg.get(d)
            where = "that address" if d == want else "another function" + ((" (window " + w["id"] + ")") if w else "")
            r["outcome"] = "stand-in"; r["named"] = want
            r["detail"] = "stand-in n115_%x; destination %s is %s" % (want, hex(d), where)
        else:
            fn = None
            if r["detail"].startswith("callee "):
                fn = r["detail"][7:].split(": ")[0].split("::")[-1]
            w = reg.get(d)
            if not (fn and w and (fn in w["label"] or any_registered)):
                return None
            r["outcome"] = "registered"; r["window"] = w["id"]
            r["detail"] = "callee %s; destination %s is registered window %s" % (fn, hex(d), w["id"])
            if fn not in w["label"] or not r_detail.startswith("callee "):
                r["detail"] += "; the probe's own callee compiles to a different body: " + r_detail
            else:
                r["detail"] += "; the probe's own callee, a layout witness, compiles to a different body: " + r_detail[7:]
        out.append(r)
    return out


def instance(cfg, sym):
    hit = [(len(t), t) for t in cfg["types"] if re.search(r"\bapp::(?:\w+::)*" + re.escape(t) + r"\b", sym)]
    return cfg["types"][max(hit)[1]] if hit else None


def write(packet, cfg, objects, libs):
    from relmatch import run
    best = run([objects], minb=cfg.get("min_bytes", 1), libs=libs, own=cfg["id_prefix"])
    node = Node(); reg = dict((w["start"], w) for w in load_registry(ROOT)["windows"] if w["target"] == "node115" and not w["id"].startswith(cfg["id_prefix"]))
    rows = []; blob = b""; place = dict(); skipped = []
    only = {int(x, 16) for x in cfg["starts"]} if cfg.get("starts") else None
    for va in sorted(best):
        hs = []
        for h in best[va]:
            res = explain(h, node, reg, cfg.get("any_registered_callee", False)) if cfg.get("symbol", "") in h["symbol"] else None
            if res is not None and instance(cfg, h["demangled"]):
                hs.append((sum(x["outcome"] != "equal" for x in res), h["demangled"], h, res))
        if not hs or (only is not None and va not in only) or va in reg:
            skipped.append(va); continue
        hs.sort(key=lambda t: t[:2]); h, res = hs[0][2], hs[0][3]; body = bytes.fromhex(h["body"])
        if sha(body) not in place:
            place[sha(body)] = len(blob); blob += body
        rows.append(dict(id=cfg["id_prefix"] + "%x" % va, start=va, end=h["end"], instance=instance(cfg, h["demangled"]),
                         probe_symbol=h["demangled"], same_code=sorted(set(t[1] for t in hs)), symbol=h["symbol"],
                         source_offset=place[sha(body)], source_body_sha256=sha(body), relocations=h["relocations"],
                         resolution=res))
    need(rows, "no function matched")
    (packet / "bodies.bin").write_bytes(blob)
    (packet / "records.json").write_text(json.dumps(dict(target_sha256=TARGET, captured_binary_executed=False, records=rows), indent=1) + "\n")
    rel = packet.relative_to(ROOT).as_posix(); wins = []
    for i, r in enumerate(rows):
        n = r["end"] - r["start"]
        w = dict(id=r["id"], label=cfg["label"] % dict(instance=r["instance"], start=hex(r["start"])), component=cfg["component"])
        if cfg.get("dependency"):
            w["dependency"] = cfg["dependency"]
        w.update(target="node115", start=r["start"], end=r["end"], target_body_sha256=sha(node.at(r["start"], n)),
                 source=dict(path=rel + "/bodies.bin", encoding="binary", offset=r["source_offset"], length=n, body_sha256=r["source_body_sha256"]),
                 source_kind=cfg["source_kind"], boundary_basis="Complete .eh_frame .text FDE and complete compiler function",
                 evidence=rel + "/records.json")
        if r["relocations"]:
            w["relocations"] = dict(path=rel + "/records.json", pointer=["records", i, "relocations"])
        wins.append(w)
    shard = ROOT / cfg["shard"]; shard.write_text(json.dumps(dict(schema_version=1, windows=wins), separators=(",", ":")) + "\n")
    reg = ROOT / "research/byte-windows.json"; d = json.loads(reg.read_text())
    if cfg["shard"] not in d["shards"]:
        d["shards"].append(cfg["shard"])
    for f in ("bodies.bin", "records.json"):
        d["evidence_sha256"][rel + "/" + f] = sha((packet / f).read_bytes())
    reg.write_text(json.dumps(d, separators=(",", ":"), ensure_ascii=False) + "\n")
    print("wrote", len(rows), "windows; matched but not taken:", [hex(x) for x in skipped])


def rebuild(packet, objects):
    doc = json.loads((packet / "records.json").read_text()); blob = (packet / "bodies.bin").read_bytes()
    have = {sha(b) for ob in members(objects) for _, _, b, _ in ob.funcs()}
    want = {r["source_body_sha256"] for r in doc["records"]}
    need(want <= have, "%d compiled bodies not reproduced" % len(want - have))
    need(all(sha(blob[r["source_offset"]:r["source_offset"] + r["end"] - r["start"]]) == r["source_body_sha256"] for r in doc["records"]), "bodies.bin")
    print("rebuild: all %d distinct compiled bodies reproduced" % len(want))


def check(packet, cfg):
    node = Node(); need(sha(node.d) == TARGET, "target digest")
    doc = json.loads((packet / "records.json").read_text()); blob = (packet / "bodies.bin").read_bytes()
    rel = packet.relative_to(ROOT).as_posix(); reg = load_registry(ROOT); win = {w["id"]: w for w in reg["windows"]}
    total = raw = fields = flips = 0; kinds = collections.Counter(); groups = collections.Counter(); bytes_ = collections.Counter()
    for f in ("bodies.bin", "records.json"):
        need(reg["evidence_sha256"][rel + "/" + f] == sha((packet / f).read_bytes()), "pin of " + f)
    for r in doc["records"]:
        n = r["end"] - r["start"]; body = blob[r["source_offset"]:r["source_offset"] + n]; tgt = node.at(r["start"], n)
        need(node.fde.get(r["start"]) == r["end"], "FDE " + r["id"]); need(sha(body) == r["source_body_sha256"], "source " + r["id"])
        c = compare(body, tgt, r["relocations"]); need(c["relocation_qualified"], "bytes " + r["id"])
        w = win[r["id"]]; need((w["start"], w["end"], w["target_body_sha256"]) == (r["start"], r["end"], sha(tgt)), "window " + r["id"])
        masked = set()
        for x, y in zip(r["relocations"], r["resolution"]):
            o = x["offset"]; masked |= set(range(o, o + 4))
            dest = r["start"] + o - x["addend"] + struct.unpack_from("<i", tgt, o)[0]
            need(dest == y["field_target"] and y["outcome"] in ("equal", "stand-in", "registered"), "operand " + r["id"])
            real = node.ptr.get(dest, dest)
            if y["outcome"] == "stand-in":
                need((real == y["named"]) == ("that address" in y["detail"]), "stand-in " + r["id"])
            if y["outcome"] == "registered":
                need(win[y["window"]]["start"] == real, "registered callee " + r["id"])
            if y["detail"].startswith("import "):
                need(node.imp.get(dest) == y["detail"][7:], "import " + r["id"])
            kinds[y["outcome"]] += 1; fields += 1
        for i in range(n):
            if i not in masked:
                bad = bytearray(body); bad[i] ^= 1
                if i % cfg.get("flip_step", 17) == 0:
                    need(not compare(bytes(bad), tgt, r["relocations"])["relocation_qualified"], "flip control"); flips += 1
        shifted = node.at(r["start"] + 1, n); need(not compare(body, shifted, [dict(x) for x in r["relocations"] if "relaxation" not in x])["relocation_qualified"], "shift control")
        total += n; raw += c["raw_equal_bytes"]; groups[r["instance"]] += 1; bytes_[r["instance"]] += n
    for g in sorted(groups):
        print("  %3d functions %6d bytes  %s" % (groups[g], bytes_[g], g))
    print("check: %d functions, %d bytes, %d raw-equal, 0 differences outside %d relocation fields" % (len(doc["records"]), total, raw, fields))
    print("operands:", dict(kinds), "; controls: %d one-bit changes and %d one-byte shifts rejected" % (flips, len(doc["records"])))


def main():
    ap = argparse.ArgumentParser(description=__doc__); ap.add_argument("packet")
    for f in ("write", "rebuild", "check"):
        ap.add_argument("--" + f, action="store_true")
    ap.add_argument("--objects"); ap.add_argument("--lib", action="append", default=[]); a = ap.parse_args()
    packet = Path(a.packet).resolve(); cfg = json.loads((packet / "packet.json").read_text())
    if a.write:
        write(packet, cfg, a.objects, a.lib)
    if a.rebuild:
        rebuild(packet, a.objects)
    if a.check:
        check(packet, cfg)


if __name__ == "__main__":
    main()

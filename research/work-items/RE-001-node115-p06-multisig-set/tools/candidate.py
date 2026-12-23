"""RE-001 p06 0x3bf1740: record and recheck one unmatched same-extent candidate (no relocation-qualified claim).
candidate.py PACKET --write --objects DIR   compiled body + relocations -> body.bin, records.json, registry window
candidate.py PACKET --check                 recompute every stated number from body.bin, records.json and the node"""
import argparse, hashlib, json, struct, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
sys.path.insert(0, str(HERE)); sys.path.insert(0, str(ROOT / "tools"))
from relobj import members, strip, demangle
from relnode import Node
from byte_progress import compare, load_registry

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x3bf1740, 0x3bf1e15
SYMBOL = "21address_map_set_users17h"
WID = "node115-p06-multisig-set-3bf1740"
SHARD = "research/byte-windows/p06-multisig-set.json"
LABEL = ("exchange: unmatched same-extent candidate, set (BTreeMap<Address, ()>, u64) for a state::Address in an "
         "L1Map<Address, (BTreeMap<Address, ()>, u64)> after 1 <= threshold <= len (Error tag 0x122) and len <= 10 "
         "(tag 0x126); frame 0x128 vs 0x108 and one store order differ (0x3bf1740)")
sha = lambda b: hashlib.sha256(b).hexdigest()

def need(c, m):
    if not c:
        sys.exit("candidate: " + m)

def write(packet, objects):
    hits = [(nm, body, rels) for ob in members(objects) for _, nm, body, rels in ob.funcs() if SYMBOL in nm]
    need(len(hits) == 1, "expected one compiled %s, got %d" % (SYMBOL, len(hits)))
    nm, body, rels = hits[0]
    need(len(body) == END - START, "compiled length %d != %d" % (len(body), END - START))
    node = Node(); need(sha(node.d) == TARGET, "target digest")
    tgt = node.at(START, END - START)
    relocs = [dict(offset=o, kind=t, width=4, addend=a) for o, t, s, a in rels]
    c = compare(body, tgt, relocs)
    (packet / "body.bin").write_bytes(body)
    rec = dict(target_sha256=TARGET, captured_binary_executed=False, start=START, end=END, symbol=strip(nm),
               demangled=demangle(nm), source_body_sha256=sha(body), target_body_sha256=sha(tgt),
               relocations=relocs, comparison=c)
    (packet / "records.json").write_text(json.dumps(rec, indent=1) + "\n")
    rel = packet.relative_to(ROOT).as_posix()
    w = dict(id=WID, label=LABEL, component="exchange", target="node115", start=START, end=END,
             target_body_sha256=sha(tgt), source=dict(path=rel + "/body.bin", encoding="binary", offset=0,
             length=END - START, body_sha256=sha(body)),
             source_kind="Rust 1.95.0 ThinLTO build of an L1Map entry insert behind the RE-005 Error model (unmatched candidate)",
             boundary_basis="Complete .eh_frame .text FDE and complete compiler function of equal length",
             evidence=rel + "/records.json", relocations=dict(path=rel + "/records.json", pointer=["relocations"]))
    (ROOT / SHARD).write_text(json.dumps(dict(schema_version=1, windows=[w]), separators=(",", ":")) + "\n")
    reg = ROOT / "research/byte-windows.json"; d = json.loads(reg.read_text())
    if SHARD not in d["shards"]:
        d["shards"].append(SHARD)
    for f in ("body.bin", "records.json"):
        d["evidence_sha256"][rel + "/" + f] = sha((packet / f).read_bytes())
    reg.write_text(json.dumps(d, separators=(",", ":"), ensure_ascii=False) + "\n")
    print("wrote", WID, len(body), "bytes")

def check(packet):
    node = Node(); need(sha(node.d) == TARGET, "target digest")
    need(node.fde.get(START) == END, "FDE extent")
    rec = json.loads((packet / "records.json").read_text()); body = (packet / "body.bin").read_bytes()
    tgt = node.at(START, END - START)
    need(sha(body) == rec["source_body_sha256"] and sha(tgt) == rec["target_body_sha256"], "bodies")
    reg = load_registry(ROOT); rel = packet.relative_to(ROOT).as_posix()
    for f in ("body.bin", "records.json"):
        need(reg["evidence_sha256"][rel + "/" + f] == sha((packet / f).read_bytes()), "pin of " + f)
    w = [x for x in reg["windows"] if x["id"] == WID]
    need(len(w) == 1 and (w[0]["start"], w[0]["end"]) == (START, END) and "unmatched same-extent candidate" in w[0]["label"], "window")
    c = compare(body, tgt, rec["relocations"]); need(c == rec["comparison"], "comparison changed")
    need(not c["relocation_qualified"], "candidate now qualifies: register it as a match instead")
    masked = set(o for r in rec["relocations"] for o in range(r["offset"], r["offset"] + 4))
    diff = [i for i in range(len(body)) if i not in masked and body[i] != tgt[i]]
    shifted = compare(body, node.at(START + 1, END - START), rec["relocations"])
    need(not shifted["relocation_qualified"] and shifted["raw_equal_bytes"] < c["raw_equal_bytes"], "shift control")
    print("check: 1 function, %d bytes, %d raw-equal, %d relocation fields, %d bytes differ outside them (first at +0x%x)"
          % (len(body), c["raw_equal_bytes"], len(rec["relocations"]), len(diff), diff[0]))
    print("control: one-byte shift gives %d raw-equal bytes" % shifted["raw_equal_bytes"])

if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__); ap.add_argument("packet")
    ap.add_argument("--write", action="store_true"); ap.add_argument("--check", action="store_true"); ap.add_argument("--objects")
    a = ap.parse_args(); p = Path(a.packet).resolve()
    if a.write:
        write(p, a.objects)
    if a.check:
        check(p)

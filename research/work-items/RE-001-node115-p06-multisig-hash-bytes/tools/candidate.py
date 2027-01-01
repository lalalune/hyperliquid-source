"""Unmatched same-extent candidate for #115 0x3d37e80: compare the compiled multi_sig_hash_bytes with the node FDE.
candidate.py PACKET --write --objects DIR   write bodies.bin, records.json and the shard
candidate.py PACKET --check                 re-derive every number offline from bodies.bin and the target
Nothing is executed. Every relocation field is resolved against node memory; bytes that differ outside the
relocation fields are listed, so the window is a candidate, not a match."""
import argparse, hashlib, json, struct, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from relobj import members, strip, demangle
from relnode import ROOT, Node, Linker
from byte_progress import compare, load_registry

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END, SYMBOL = 0x3d37e80, 0x3d3852d, "multi_sig_hash_bytes"
ID = "node115-p06-multisig-hash-bytes-3d37e80"
SHARD = "research/byte-windows/p06-multisig-hash-bytes.json"
LABEL = ("unmatched same-extent candidate: action-wire MultiSig hash bytes, [0x02] ++ rmp(MultiSigVecData{signature_chain_id, "
         "multi_sig_user, signatures, outer_signer, inner_custom_vec}) (0x3d37e80); 1709/1709 bytes, one store group reordered")
sha = lambda b: hashlib.sha256(b).hexdigest()


def need(ok, why):
    if not ok:
        raise SystemExit("FAIL: " + why)


def masked(rel):
    m = set()
    for r in rel:
        m |= set(range(r["offset"], r["offset"] + 4))
    return m


def write(packet, objects):
    node = Node(); need(sha(node.d) == TARGET, "target digest"); need(node.fde.get(START) == END, "FDE")
    objs = list(members(objects)); lk = Linker(node, objs)
    hit = [(ob, nm, body, rels) for ob in objs for _, nm, body, rels in ob.funcs() if SYMBOL in demangle(nm)]
    need(len(hit) == 1, "expected one compiled %s, found %d" % (SYMBOL, len(hit)))
    ob, nm, body, rels = hit[0]; n = END - START; tgt = node.at(START, n)
    need(len(body) == n, "length %d vs %d" % (len(body), n))
    patched = bytearray(tgt)
    for o, *_ in rels:
        patched[o:o + 4] = body[o:o + 4]
    rows, why = lk.fields(bytes(patched), rels, START); need(rows is not None, "relocation fields: %s" % why)
    reg = {w["start"]: w for w in load_registry(ROOT)["windows"] if w["target"] == "node115"}
    res = []
    for r, s, d, slot in rows:
        oc, dt = lk.resolve(ob, s, d, slot, 0, r["addend"]); real = node.ptr.get(d, d) if isinstance(d, int) else d
        w = reg.get(real)
        if oc != "equal" and "n115_36c5720" in dt:
            oc = "stand-in" if real == 0x36c5720 else "differs"
            dt = "stand-in n115_36c5720; destination %#x" % real + ("" if oc == "differs" else " is that address")
        elif oc != "equal" and w and dt.startswith("callee ") and dt[7:].split(": ")[0].split("::")[-1][:20] in w["label"]:
            oc = "registered"
            dt = "callee %s; destination %#x is registered window %s; the callee built here compiles to a different body (%s)" % (
                dt[7:].split(": ")[0], real, w["id"], dt.split(": ", 1)[-1])
        res.append(dict(offset=r["offset"], outcome=oc, detail=dt, symbol=strip(ob.sym[s][0]), field_target=d,
                        destination=real, destination_window=w["id"] if w else None))
    rel = [r for r, *_ in rows]; m = masked(rel)
    diff = [i for i in range(n) if body[i] != tgt[i] and i not in m]
    doc = dict(target_sha256=TARGET, captured_binary_executed=False, records=[dict(
        id=ID, start=START, end=END, probe_symbol=demangle(nm), symbol=strip(nm), source_offset=0,
        source_body_sha256=sha(body), target_body_sha256=sha(tgt), relocations=rel, resolution=res,
        differing_offsets_outside_relocations=diff)])
    need(not any("prior_candidate" in w for w in json.loads((ROOT / SHARD).read_text())["windows"]), "row already replaced")
    (packet / "bodies.bin").write_bytes(body)
    (packet / "records.json").write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n")
    relp = packet.relative_to(ROOT).as_posix()
    w = dict(id=ID, label=LABEL, component="action-wire", target="node115", start=START, end=END, target_body_sha256=sha(tgt),
             source=dict(path=relp + "/bodies.bin", encoding="binary", offset=0, length=n, body_sha256=sha(body)),
             source_kind="Rust 1.95.0 ThinLTO build (codegen-units 3) of the MultiSig hash-bytes encoder over the RE-005 Error model",
             boundary_basis="Complete .eh_frame .text FDE and complete compiler function of equal length; bytes differ outside relocations",
             evidence=relp + "/records.json", relocations=dict(path=relp + "/records.json", pointer=["records", 0, "relocations"]))
    (ROOT / SHARD).write_text(json.dumps(dict(schema_version=1, windows=[w]), separators=(",", ":"), sort_keys=True) + "\n")
    regp = ROOT / "research/byte-windows.json"; d = json.loads(regp.read_text())
    if SHARD not in d["shards"]:
        d["shards"].append(SHARD)
    for f in ("bodies.bin", "records.json"):
        d["evidence_sha256"][relp + "/" + f] = sha((packet / f).read_bytes())
    regp.write_text(json.dumps(d, separators=(",", ":"), ensure_ascii=False, sort_keys=True) + "\n")
    print("wrote 1 candidate window; %d differing bytes outside %d relocation fields" % (len(diff), len(rel)))


def check(packet):
    node = Node(); need(sha(node.d) == TARGET, "target digest"); need(node.fde.get(START) == END, "FDE")
    doc = json.loads((packet / "records.json").read_text()); r = doc["records"][0]; body = (packet / "bodies.bin").read_bytes()
    reg = load_registry(ROOT); relp = packet.relative_to(ROOT).as_posix(); win = {w["id"]: w for w in reg["windows"]}
    for f in ("bodies.bin", "records.json"):
        need(reg["evidence_sha256"][relp + "/" + f] == sha((packet / f).read_bytes()), "pin of " + f)
    n = END - START; tgt = node.at(START, n); need(sha(body) == r["source_body_sha256"] and len(body) == n, "source")
    w = win[ID]
    while "prior_candidate" in w:  # a later packet replaced this row and kept it
        w = w["prior_candidate"]
    need((w["start"], w["end"], w["target_body_sha256"]) == (START, END, sha(tgt)), "window")
    need("unmatched same-extent candidate" in w["label"], "label")
    c = compare(body, tgt, r["relocations"]); need(not c["relocation_qualified"], "candidate unexpectedly qualifies")
    m = masked(r["relocations"]); diff = [i for i in range(n) if body[i] != tgt[i] and i not in m]
    need(diff == r["differing_offsets_outside_relocations"], "differing offsets")
    kinds = {}
    need(all(y["outcome"] in ("equal", "stand-in", "registered") for y in r["resolution"]), "unaccounted relocation")
    for x, y in zip(r["relocations"], r["resolution"]):
        dest = START + x["offset"] - x["addend"] + struct.unpack_from("<i", tgt, x["offset"])[0]
        need(dest == y["field_target"], "operand at %#x" % x["offset"])
        if y["outcome"] == "registered":
            need(win[y["detail"].split("registered window ")[1].split(";")[0]]["start"] == node.ptr.get(dest, dest), "registered callee")
        if y["outcome"] == "stand-in":
            need(node.ptr.get(dest, dest) == 0x36c5720, "stand-in")
        kinds[y["outcome"]] = kinds.get(y["outcome"], 0) + 1
    raw = sum(1 for i in range(n) if body[i] == tgt[i])
    print("check: 1 function, %d bytes, %d raw-equal, %d bytes differ outside %d relocation fields (offsets %#x..%#x)"
          % (n, raw, len(diff), len(r["relocations"]), min(diff), max(diff)))
    print("operands:", ", ".join("%s=%d" % kv for kv in sorted(kinds.items())))


def main():
    ap = argparse.ArgumentParser(description=__doc__); ap.add_argument("packet")
    ap.add_argument("--write", action="store_true"); ap.add_argument("--check", action="store_true"); ap.add_argument("--objects")
    a = ap.parse_args(); packet = Path(a.packet).resolve()
    if a.write:
        write(packet, a.objects)
    if a.check:
        check(packet)


if __name__ == "__main__":
    main()

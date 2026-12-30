"""Compare the RE-008-alt-book-user-state-decoders harness with #115: complete functions, operands, and the text behind every &str operand.

The comparison is RE-008-alt-state-decoders/census.py with the text check of RE-008-node115-visitor-seq-names.

census.py --write OBJDIR     write bodies.bin and census.json for the starts listed in plan.json
census.py --verify [--rebuild OBJDIR]
census.py --register
"""
import argparse, hashlib, importlib.util, json, re, struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("seq_names", HERE.parent / "RE-008-node115-visitor-seq-names/census.py")
names = importlib.util.module_from_spec(spec)
spec.loader.exec_module(names)
shared = names.shared
shared.HERE = HERE
PLAN = json.loads((HERE / "plan.json").read_text(encoding="utf-8"))
STARTS = {int(a, 16) for a in PLAN["starts"]}
TEXTS = {}
target_pair = names.target_pair


def operand_check(t, obj, fn, start):
    c, bad, text = names.base_check(t, obj, fn, start)
    found = []
    for off, kind, sym, addend in fn[2]:
        want = names.pair(obj, sym, addend) if kind in shared.PC else None
        if want is None or b"/src/" in want:      # Location paths differ by build directory
            continue
        at = start + off - addend + struct.unpack("<i", t.read(start + off, 4))[0]
        if names.target_pair(t, at) != want:
            bad.append((off, "text " + want[:40].decode("latin1")))
        else:
            c["text"] += 1
            text.append(want)
            found.append([off, want.decode()])
    if not bad:
        TEXTS[start, hashlib.sha256(fn[1]).hexdigest()] = found
    return c, bad, text


def candidates(t, objdir, crate):
    return {a: v for a, v in names.base_candidates(t, objdir, crate).items() if a in STARTS}


def write(objdir):
    shared.write(objdir)
    path = HERE / "census.json"
    doc = json.loads(path.read_text(encoding="utf-8"))
    for w in doc["windows"]:
        w["texts"] = TEXTS[w["start"], w["body_sha256"]]
        # The PerpMarket and SpotMarket instances compile to one body; which market a copy serves is not checked here.
        w["symbol"] = re.sub(r"alt_state_decode::book::(Perp|Spot)Market", "M", w["symbol"])
    path.write_text(json.dumps(doc, separators=(",", ":")) + "\n", encoding="utf-8")


def verify(objdir=None):
    doc = shared.verify(objdir)
    t = shared.Target()
    for w in doc["windows"]:
        addend = {r["offset"]: r["addend"] for r in w["relocations"]}
        for off, want in w["texts"]:
            at = w["start"] + off - addend[off] + struct.unpack("<i", t.read(w["start"] + off, 4))[0]
            assert names.target_pair(t, at) == want.encode(), (hex(w["start"]), off)
    return doc


_attribution = shared.attribution


def attribution(symbol, plan, text):
    # The derived UserStateSerde visit_seq instantiated over serde's SeqDeserializer names no record text of its own;
    # its only data operands are serde_core value.rs panic Locations, so RE-001 owners.tsv gives it to
    # crate:serde_core. Tag it as that dependency, never as first-party orderbook credit.
    if "UserStateSerde<_> as serde_core::de::Deserialize>::deserialize::__Visitor<" in symbol \
            and "::visit_seq::<serde_core::de::value::SeqDeserializer<" in symbol:
        return "foundation", "vendored-crates"
    return _attribution(symbol, plan, text)


shared.attribution = attribution
shared.operand_check = operand_check
shared.candidates = candidates

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--write", metavar="OBJDIR")
    p.add_argument("--register", action="store_true")
    p.add_argument("--verify", action="store_true")
    p.add_argument("--rebuild", metavar="OBJDIR")
    a = p.parse_args()
    if a.write:
        write(a.write)
    if a.register:
        shared.register()
    if a.verify:
        d = verify(a.rebuild)
        print("verified", d["windows_total"], "windows", d["bytes_total"], "bytes", d["raw_equal_bytes"], "raw-equal")

#!/usr/bin/env python3
"""Select, register and recheck the #115 functions of scope.tsv that one of the harness builds listed in plan.json "builds" reproduces.

census.py --write DIRS               compare post-ThinLTO objects (comma-separated) with uncovered functions of scope.tsv
census.py --register                 write the byte-window shard and pin the evidence digests
census.py --names DIRS               record the v0-mangled symbol of each selected body in names.tsv, from a build with
                                     RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" (labels only)
census.py --verify [--rebuild DIRS]  recheck the packet, optionally against fresh objects
The ELF, object and operand checks are those of the trading-state JSON packet.
"""
import argparse
import hashlib
import importlib.util
import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "RE-010-alt-trading-state-json-decoders/census.py"
spec = importlib.util.spec_from_file_location("json_census", BASE)
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
base.HERE = HERE


def occupied():
    """Skip everything outside scope.tsv and everything another packet already registered."""
    plan = json.loads((HERE / "plan.json").read_text(encoding="utf-8"))
    scope = set(int(x.split("\t")[0], 16) for x in (HERE / "scope.tsv").read_text(encoding="utf-8").splitlines()[1:])
    reg = base.byte_progress.load_registry(base.ROOT)
    taken = sorted((w["start"], w["end"]) for w in reg["windows"] if w["target"] == "node115" and not w["id"].startswith(plan["prefix"]))
    starts = [a for a, _ in taken]

    def hit(a, e):
        i = base.bisect.bisect_left(starts, e)
        return a not in scope or any(y > a for _, y in taken[max(0, i - 3):i])
    return hit


plain_attribution = base.attribution


def attribution(symbol, plan, text):
    """`impl DeserializeSeed for PhantomData` is serde_core code although its symbol starts with `core::`."""
    if symbol.startswith("<core::marker::PhantomData<T> as serde_core::"):
        return "foundation", "vendored-crates"
    return plain_attribution(symbol, plan, text)


def names(objdir):
    """Find each selected body in a v0-mangled build of the same harness and keep its symbol (labels only)."""
    doc = json.loads((HERE / "census.json").read_text(encoding="utf-8"))
    want = {w["body_sha256"] for w in doc["windows"]}
    found = {}
    for p in base.objects(objdir, doc["crate"]):
        for fn in base.Obj(p).funcs:
            h = hashlib.sha256(fn[1]).hexdigest()
            if h in want:
                found.setdefault(h, set()).add(fn[0])
    rows = ["start\tbody_sha256\tv0_symbols"]
    for w in doc["windows"]:
        syms = sorted(found.get(w["body_sha256"], ()))
        rows.append(f"0x{w['start']:x}\t{w['body_sha256']}\t" + " | ".join(base.demangle(syms) if syms else []))
    (HERE / "names.tsv").write_text("\n".join(rows) + "\n", encoding="utf-8")
    print("named", sum(bool(found.get(w["body_sha256"])) for w in doc["windows"]), "of", len(doc["windows"]))


def record_of(symbol):
    """deserialize_struct::<<R<_> as Deserialize>::deserialize::__Visitor<A>> gives R<A>, module paths dropped."""
    m = re.search(r"::<<((?:\w+::)*\w+)(?:<[_, ]*>)? as serde_core::de::Deserialize>::deserialize::__Visitor(<.*>)?>$", symbol)
    if not m:
        return None
    return re.sub(r"\b\w+::", "", m[1] + (m[2] or ""))


plain_register = base.register


def register():
    """Register as the shared code does, then put the harness record each reader reads into its label.

    A reader of a record listed under plan.json "owners" is credited to that component (dependency vendored-crates);
    plan.json "owners_by_start" names the component and label of a window whose symbol names no record.
    """
    plain_register()
    plan = json.loads((HERE / "plan.json").read_text(encoding="utf-8"))
    rows = {int(l.split("\t")[0], 16): l.split("\t")[2] for l in (HERE / "names.tsv").read_text(encoding="utf-8").splitlines()[1:]}
    path = base.ROOT / plan["shard"]
    shard = json.loads(path.read_text(encoding="utf-8"))
    for w in shard["windows"]:
        recs = sorted({r for r in map(record_of, rows.get(w["start"], "").split(" | ")) if r})
        if not recs and rows.get(w["start"]):
            sym = re.sub(r"\b(\w+::)+(?=\w)", "", rows[w["start"]].split(" | ")[0])
            w["label"] = f"harness symbol {sym} (0x{w['start']:x})"[:400]
        if recs:
            how = "deserialize_tuple_struct" if "deserialize_tuple_struct" in w["label"] else "deserialize_struct"
            w["label"] = (f"serde_json 1.0.154 StrRead {how} inlining the derived visitor of harness record "
                          f"{' / '.join(recs)} (0x{w['start']:x})")
            owner = {plan.get("owners", {}).get(r.split("<")[0]) for r in recs} - {None}
            if owner:
                w["component"] = owner.pop()
        at = plan.get("owners_by_start", {}).get(f"0x{w['start']:x}")
        if at:
            w["component"], w["label"] = at["component"], f"{at['label']} (0x{w['start']:x})"
    path.write_text(json.dumps(shard, separators=(",", ":")) + "\n", encoding="utf-8")


plain_objects = base.objects


def objects(objdir, crate):
    """DIRS entries are DIR@CRATE: each build is searched for its own crate's objects (and serde_json's), and the
    post-ThinLTO units of a binary crate (CRATE-HASH.CRATE.HASH-cgu.NN.rcgu.o)."""
    out = []
    for d in str(objdir).split(","):
        d, _, c = d.partition("@")
        out.extend(plain_objects(d, c or crate))
        out.extend(sorted(Path(x) for x in base.glob.glob(f"{d}/{c or crate}-*.{c or crate}.*-cgu.*.rcgu.o")))
    return out


def serialize_attribution(symbol, plan, text):
    """A derived Serialize of a harness type listed in plan.json serialize_owners is that component's code."""
    m = re.match(r"^\w+::(?:\w+::)*_::<impl serde_core::ser::Serialize for \w+::(?:\w+::)*(\w+)(?:<[^>]*>)?>::serialize", symbol)
    if m and m[1] in plan.get("serialize_owners", {}):
        return plan["serialize_owners"][m[1]], None
    return attribution(symbol, plan, text)


base.objects = objects
base.occupied = occupied
base.attribution = serialize_attribution
if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--write", metavar="DIRS")
    p.add_argument("--names", metavar="DIRS")
    p.add_argument("--register", action="store_true")
    p.add_argument("--verify", action="store_true")
    p.add_argument("--rebuild", metavar="DIRS")
    a = p.parse_args()
    if a.write:
        base.write(a.write)
    if a.names:
        names(a.names)
    if a.register:
        register()
    if a.verify:
        d = base.verify(a.rebuild)
        print("verified", d["windows_total"], "windows", d["bytes_total"], "bytes", d["raw_equal_bytes"], "raw-equal")

#!/usr/bin/env python3
"""Select, register and recheck the #115 functions of scope.tsv that the NaiveDate serde_json serialize harness reproduces.

census.py --attribute                after --names: give each window the owner component of plan.json when the harness record
                                     named by its v0 symbol is the type the function-owner table names for that start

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


def objects(objdir, crate):
    """The harness is a binary crate: its post-ThinLTO objects are DIR/<crate>-H.<crate>.H-cgu.N.rcgu.o."""
    out = []
    for d in str(objdir).split(chr(44)):
        out.extend(sorted(Path(d).glob(crate + "-*." + crate + ".*-cgu.*.rcgu.o")))
    return out


plain_attribution = base.attribution


def attribution(symbol, plan, text):
    """chrono's NaiveDate Serialize impl (collect_str of serde_json inlined) is published-crate code."""
    if re.match(r"<?chrono::naive::date::serde::<impl serde_core::ser::Serialize for chrono::naive::date::NaiveDate>>?::serialize", symbol):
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


def attribute():
    """Owner component from plan.json, kept only where the v0-named harness record agrees with the owner table's type."""
    plan = json.loads((HERE / "plan.json").read_text(encoding="utf-8"))
    owners = {int(r["start"], 16): r for r in plan["owners"]}
    rows = {int(l.split("\t")[0], 16): l.split("\t")[2] for l in (HERE / "names.tsv").read_text(encoding="utf-8").splitlines()[1:]}
    path = HERE / "census.json"
    doc = json.loads(path.read_text(encoding="utf-8"))
    for w in doc["windows"]:
        recs = {r for r in map(record_of, rows.get(w["start"], "").split(" | ")) if r}
        bases = {re.sub(r"<.*", "", r) for r in recs}
        o = owners.get(w["start"])
        if o and bases == {o["type"]}:
            w["component"], w["dependency"] = o["component"], None
        print(hex(w["start"]), sorted(recs), "owner", o and (o["type"], o["component"], o["owner_class"]),
              "->", w["component"], w["dependency"])
    path.write_text(json.dumps(doc, separators=(",", ":")) + "\n", encoding="utf-8")


plain_register = base.register


def register():
    """Register as the shared code does, then put the harness record each reader reads into its label."""
    plain_register()
    plan = json.loads((HERE / "plan.json").read_text(encoding="utf-8"))
    rows = {int(l.split("\t")[0], 16): l.split("\t")[2] for l in (HERE / "names.tsv").read_text(encoding="utf-8").splitlines()[1:]}
    path = base.ROOT / plan["shard"]
    shard = json.loads(path.read_text(encoding="utf-8"))
    for w in shard["windows"]:
        w["label"] = ("chrono 0.4.38 <NaiveDate as Serialize>::serialize for &mut serde_json::Serializer<&mut Vec<u8>> "
                      "(CompactFormatter), serde_json collect_str inlined: quote, fmt::write of the Debug form through the "
                      f"Adapter, quote, io::Error drop on the error path (0x{w['start']:x})")
    path.write_text(json.dumps(shard, separators=(",", ":")) + "\n", encoding="utf-8")


base.occupied = occupied
base.objects = objects
base.attribution = attribution
if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--write", metavar="DIRS")
    p.add_argument("--names", metavar="DIRS")
    p.add_argument("--attribute", action="store_true")
    p.add_argument("--register", action="store_true")
    p.add_argument("--verify", action="store_true")
    p.add_argument("--rebuild", metavar="DIRS")
    a = p.parse_args()
    if a.write:
        base.write(a.write)
    if a.names:
        names(a.names)
    if a.attribute:
        attribute()
    if a.register:
        register()
    if a.verify:
        d = base.verify(a.rebuild)
        print("verified", d["windows_total"], "windows", d["bytes_total"], "bytes", d["raw_equal_bytes"], "raw-equal")

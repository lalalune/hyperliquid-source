"""RE-001 #3914 (assets PerpMeta). Match derived visit_seq functions of #115 that read a struct from a byte string,
with the functions of builds that use different numbers of codegen units pooled.

replay.py                         recheck the retained bodies against #115
replay.py BUILD...                the compiled functions must reproduce the retained records
replay.py --write BUILD_2 BUILD_12  regenerate records.json and bodies.bin from builds with 2 and 12 codegen units
"""
from collections import defaultdict
from pathlib import Path
import argparse
import hashlib
import json
import re

from target import HERE, Target, base

match, require, SHA = base.match, base.require, base.SHA
ROLE = re.compile(r"^<<(\w+)(?:<[^>]*>)? as Deserialize>::__Visitor(<.*>)? as Visitor>"
                  r"::visit_seq::<SeqDeserializer<Copied<Iter<u8>>, Error>>$")
ANY = re.compile(r"^<Deserializer<ReadRefReader<\[u8\]>>>::any_inner::<<(\w+)(?:<[^>]*>)? as Deserialize>::__Visitor(<.*>)?>$")


class _Role:
    """visit_seq over a byte string, or the rmp-serde any_inner of the same visitor."""
    def match(self, role):
        return ROLE_SEQ.match(role) or ANY.match(role)


ROLE_SEQ, ROLE = ROLE, _Role()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def replay(models, starts):
    target = Target()
    callers = target.callers(starts)
    by_size, by_role = defaultdict(list), defaultdict(list)
    for i, m in enumerate(models):
        by_role[m["role"]].append(i)
        if ROLE.match(m["role"]):
            by_size[len(m["body"])//2].append(i)
    records, used, rejected = [], {}, []
    for start in starts:
        size, code = target.fdes[start] - start, target.code(start)
        found = {i: e for i in by_size[size] if (e := match(models[i], code, start, target.image)) is not None}
        if not found:
            continue
        names, basis = target.own_names(start), dict(kind="own text")
        if not names:
            who = sorted(callers[start])
            names = set.union(set(), *map(target.reader_names, who))
            basis = dict(kind="caller", callers=who)
        fit = [i for i in found if ROLE.match(models[i]["role"])[1] in names]
        kinds = {ROLE.match(models[i]["role"])[1] for i in fit}
        if len(kinds) != 1:
            rejected.append((start, sorted(names), sorted(models[i]["role"] for i in found)))
            continue
        rows = []
        for role, dest in sorted(set(found[fit[0]])):
            n = target.fdes.get(dest, dest) - dest
            # None: the object file does not define the function, such as the allocator.
            rows.append(dict(role=role[:300], target=dest, equal=None if role not in by_role else n > 0 and any(
                len(models[i]["body"]) == 2*n and match(models[i], target.code(dest), dest, target.image) is not None
                for i in by_role[role])))
        m = models[fit[0]]
        body = bytes.fromhex(m["body"])
        fixed = {f["offset"]+j for f in m["fields"] for j in range(4)}
        records.append(dict(
            start=start, end=start+size, type=kinds.pop(), basis=basis,
            instances=sorted({ROLE.match(models[i]["role"])[2] or "" for i in fit}), model=used.setdefault(fit[0], len(used)),
            target_body_sha256=digest(code), source_body_sha256=digest(body),
            raw_equal=sum(a == b for a, b in zip(code, body)), outside=size-len(fixed), callees=rows,
            relocations=[dict(offset=f["offset"], type=f["kind"], addend=f["addend"]) for f in m["fields"]]))
    for r in records:
        r["source_offset"] = sum(len(models[i]["body"])//2 for i in list(used)[:r["model"]])
    return dict(target_sha256=SHA, models=[models[i] for i in used], records=records), rejected


def recheck(proof):
    """The retained models and records against #115, without a build."""
    target = Target()
    callers = target.callers(r["start"] for r in proof["records"])
    for r in proof["records"]:
        m, start = proof["models"][r["model"]], r["start"]
        body, code = bytes.fromhex(m["body"]), target.code(start)
        edges = match(m, code, start, target.image)
        require(edges is not None and target.fdes[start] == r["end"], f"{start:#x} differs")
        require({(a[:300], b) for a, b in edges} == {(c["role"], c["target"]) for c in r["callees"]}, "callees")
        require((digest(code), digest(body)) == (r["target_body_sha256"], r["source_body_sha256"]), "digests")
        require(sum(a == b for a, b in zip(code, body)) == r["raw_equal"], "raw equal")
        names = target.own_names(start)
        if r["basis"]["kind"] == "caller":
            require(not names and r["basis"]["callers"] == sorted(callers[start]), "callers")
            names = set.union(*map(target.reader_names, r["basis"]["callers"]))
        require(r["type"] in names, "name")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs="*", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    records, bodies = HERE / "records.json", HERE / "bodies.bin"
    starts = [int(x, 16) for x in (HERE / "starts.txt").read_text().split()]
    if args.builds:
        compiled = []
        for build in args.builds:
            compiled += [m for m in base.extract(build) if m not in compiled]
        proof, rejected = replay(compiled, starts)
        if args.write:
            require(len({b.resolve() for b in args.builds}) == 2, "two builds required: 2 and 12 codegen units")
            records.write_text(json.dumps(proof, separators=(",", ":")) + "\n")
            bodies.write_bytes(base.image_of(proof["models"]))
        for start, names, roles in rejected:
            print(f"not registered, name not settled: {start:#x} {names} {roles}", flush=True)
        require(json.loads(records.read_bytes()) == proof, "packet drift")
    proof = json.loads(records.read_bytes())
    require(bodies.read_bytes() == base.image_of(proof["models"]), "bodies drift")
    recheck(proof)
    rows = proof["records"]
    print(HERE.name, SHA, "builds", len(args.builds), flush=True)
    print("candidates", len(starts), "windows", len(rows), "bytes", sum(r["end"]-r["start"] for r in rows),
          "distinct bodies", len(proof["models"]), "outside relocations", sum(r["outside"] for r in rows),
          "raw equal", sum(r["raw_equal"] for r in rows), flush=True)
    edges = [c for r in rows for c in r["callees"] if c["equal"] is not None]
    print("functions referred to", len(edges), "with the body of the compiled function", sum(c["equal"] for c in edges),
          "windows where all agree", sum(all(c["equal"] is not False for c in r["callees"]) for r in rows), flush=True)
    print("named by own text", sum(r["basis"]["kind"] == "own text" for r in rows),
          "by callers", sum(r["basis"]["kind"] == "caller" for r in rows), flush=True)


if __name__ == "__main__":
    main()

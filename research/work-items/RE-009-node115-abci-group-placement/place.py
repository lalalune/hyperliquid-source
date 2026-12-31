"""Place the owned-group and batch-vector compiler bodies of node #115.

Only static reads. Every destination of a function is predicted from evidence
outside that function: the ELF import tables, the unique target FDE holding a
callee's compiled body, or a relocation in a different caller that names the
same compiler symbol. Its own bytes are read once, for the final comparison.
"""
from collections import defaultdict
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
BATCH = HERE.parent / "RE-009-node115-abci-hash-batch-identity"
GROUP = HERE.parent / "RE-009-node115-abci-group-identity"
sys.path.insert(0, str(BATCH))
from check import PROBES, ROOT, Target, compare, functions, require, sha
from links import imports

# hash_probe's bridge calls synthetic capture/emit stand-ins, so its symbols
# name no target function. Placed elsewhere or out of scope here.
SKIP = {"root_bridge", "drop_node", "drop_row", "advance"}


def symbol(name):
    """ThinLTO appends a module number to promoted locals."""
    return re.sub(r"\.llvm\.\d+$", "", name)


def archive():
    units = []
    for packet in (GROUP, BATCH):
        blob = (packet / "bodies.bin").read_bytes()
        for r in json.loads((packet / "compiled.json").read_bytes())["records"]:
            if r["role"] in SKIP:
                continue
            at = r["source_offset"]
            body = blob[at:at + r["source_length"]]
            require(sha(body) == r["source_body_sha256"], "compiler bytes")
            fields = [dict(f, symbol=symbol(l["source_symbol"]))
                      for f, l in zip(r["relocations"], r["links"], strict=True)]
            units.append(dict(start=r["start"], role=r["role"], packet=packet.name,
                              symbol=symbol(r["symbol"]), body=body, fields=fields))
    require(len({u["start"] for u in units}) == len(units), "duplicate FDE")
    return sorted(units, key=lambda u: u["start"])


def masked(body, fields):
    out = bytearray(body)
    for f in fields:
        out[f["offset"]:f["offset"] + 4] = bytes(4)
    return bytes(out)


class Evidence:
    """Callers' operands and callee bodies, indexed by the FDE they were read from."""

    def __init__(self, target, units, skip=()):
        stubs = [va for va, name in imports(target).items() if name == "_Unwind_Resume"]
        require(len(stubs) == 1, "unwind import")
        self.unwind = stubs[0]
        self.edges = defaultdict(set)
        self.bodies = defaultdict(set)
        lengths = defaultdict(list)
        for start, fde in target.fdes.items():
            lengths[fde["end"] - start].append(start)
        for u in units:
            for f in u["fields"]:
                if u["start"] not in skip:
                    disp = struct.unpack("<i", target.read(u["start"] + f["offset"], 4))[0]
                    self.edges[f["symbol"], f["kind"]].add(
                        (u["start"], u["start"] + f["offset"] + disp - f["addend"]))
            want = masked(u["body"], u["fields"])
            for start in lengths[len(want)]:
                if start not in skip and masked(target.body(start), u["fields"]) == want:
                    self.bodies[u["symbol"]].add(start)

    def destination(self, start, field):
        name, kind = field["symbol"], field["kind"]
        if name == "_Unwind_Resume" and kind == 4:
            return self.unwind, "plt_import"
        bodies = self.bodies[name] - {start}
        if kind == 4 and len(bodies) == 1:
            return min(bodies), "unique_body"
        # Never consult an operand of the function being placed.
        peers = [(abs(at - start), at, dest) for at, dest in self.edges[name, kind] if at != start]
        if peers:
            return min(peers)[2], "nearest_caller"
        if kind == 4 and bodies:
            return min(bodies, key=lambda a: (abs(a - start), a)), "nearest_body"
        return None, "none"


def predict(evidence, unit):
    result = []
    for f in unit["fields"]:
        dest, rule = evidence.destination(unit["start"], f)
        result.append(dict(f, destination=dest, rule=rule))
    return result


def place(start, body, predictions):
    out = bytearray(body)
    for p in predictions:
        at = p["offset"]
        require(p["width"] == 4 and p["addend"] == -4 and out[at:at + 4] == bytes(4),
                "not a compiler placeholder")
        require(p["destination"] is not None, "no prediction")
        struct.pack_into("<i", out, at, p["destination"] + p["addend"] - start - at)
    return bytes(out)


def replay(target, units):
    evidence = Evidence(target, units)
    frozen = [(u, predict(evidence, u)) for u in units]
    rows, stream = [], bytearray()
    for u, fields in frozen:
        start, body = u["start"], u["body"]
        native = target.body(start)
        require(compare(body, native, u["fields"])["relocation_qualified"], "source body")
        row = dict(start=start, end=start + len(body), role=u["role"], packet=u["packet"],
                   source_sha256=sha(body), before=sum(x == y for x, y in zip(body, native, strict=True)),
                   fields=fields)
        missing = [i for i, p in enumerate(fields) if p["destination"] is None]
        wrong = [i for i, p in enumerate(fields) if i not in missing and
                 place(start, body, [p])[p["offset"]:p["offset"] + 4] !=
                 native[p["offset"]:p["offset"] + 4]]
        if missing or wrong:
            row.update(accepted=False, unresolved=missing, mispredicted=wrong)
        else:
            linked = place(start, body, fields)
            require(linked == native, "raw body")
            row.update(accepted=True, offset=len(stream), linked_sha256=sha(linked))
            stream.extend(linked)
        rows.append(row)
    accepted = [r for r in rows if r["accepted"]]
    tally = defaultdict(lambda: [0, 0])
    for r in rows:
        bad = set(r.get("unresolved", [])) | set(r.get("mispredicted", []))
        for i, p in enumerate(r["fields"]):
            tally[p["rule"]][i in bad] += 1
    return dict(target_sha256=sha(target.data),
                summary=dict(windows=len(rows), accepted=len(accepted),
                             accepted_bytes=len(stream), raw_before=sum(r["before"] for r in accepted),
                             fields=sum(len(r["fields"]) for r in rows),
                             rules={k: dict(right=v[0], wrong=v[1]) for k, v in sorted(tally.items())}),
                rows=rows), bytes(stream)


def rebuild(units):
    """Compile the probes again and require the archived bodies, fields and symbols.

    Only the .llvm.<module> suffix of promoted locals may change; it follows
    the build directory.
    """
    sys.path.insert(0, str(GROUP))
    import check_groups
    # One symbol can have a different body in each inlining profile.
    live = []

    def add(name, body, fields):
        live.append((symbol(name), body, [dict(r, symbol=symbol(dest)) for r, dest, _ in fields]))

    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        out = Path(tmp)
        check_groups.compile_probes(out)
        for name, body, fields in check_groups.select(out).values():
            add(name, body, fields)
        needles = [n for role, n, _ in PROBES["live"] if role not in SKIP]
        for path in sorted((out / "release/deps").glob("live_probe-*.rcgu.o")):
            for name, body, fields in functions(path.read_bytes(), needles):
                add(name, body, fields)
    for u in units:
        require((u["symbol"], u["body"], u["fields"]) in live, hex(u["start"]))
    print("live objects contain all", len(units), "archived units")


if __name__ == "__main__":
    units = archive()
    if "--rebuild" in sys.argv:
        rebuild(units)
    report, linked = replay(Target(), units)
    for name, data in (("records.json", (json.dumps(report, indent=1, sort_keys=True) + "\n").encode()),
                       ("linked.bin", linked)):
        if "--write" in sys.argv:
            (HERE / name).write_bytes(data)
        require((HERE / name).read_bytes() == data, name)
    print(json.dumps(report["summary"], sort_keys=True))

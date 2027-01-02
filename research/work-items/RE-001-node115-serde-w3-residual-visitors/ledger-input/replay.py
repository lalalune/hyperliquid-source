"""Reproduce the #115 AwsName ownership transition from its pinned Git inputs."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
LEDGER = HERE.parents[1] / "RE-001-node115-fde-residual-ledger"
BIRTH = "349e84afd1097498dde6e808487d766a42df2ce9"
BEFORE = "6c795740431fd2af1748431bfb2860a3ea14dc79"
AFTER = "669b7cdf0b489006f006c642555d26233e546a32"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
LO, HI = 0x14be160, 0x14be627


def load(path):
    spec = importlib.util.spec_from_file_location(path.stem, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def sha(data):
    return hashlib.sha256(data).hexdigest()


def overlap(db):
    return [w for w in db["windows"] if w["target"] == "node115"
            and w["start"] < HI and LO < w["end"]]


def main():
    if not __debug__:
        raise RuntimeError("enable assertions")
    ledger = load(LEDGER / "ledger.py")
    visitor = load(HERE.parent / "census.py")
    from fde_extents import fde_extents

    data, secs = visitor.load_target()
    if not (sha(data) == TARGET):
        raise AssertionError()
    print("Linux x86-64 #115", TARGET)
    _, fdes, _ = fde_extents(data)
    fde, = [f for f in fdes if f["start"] == LO]
    if not ((fde["section"], fde["end"], fde["fde"], fde["cie"], fde["lsda"], fde["index"]) == (
        ".text", HI, 0xcad6fc, 0xca6ed8, None, 1107)):
        raise AssertionError()
    print("FDE", hex(fde["fde"]), "CIE", hex(fde["cie"]), "index", fde["index"], "no LSDA")
    del fdes

    def prior(path):
        return ledger._git_show(BIRTH, str((LEDGER / path).relative_to(ROOT)))

    old = prior("residual.tsv")
    summary = prior("summary.json")
    if not (sha(old) == "567c06d5fadcbbfb7e947787c2f46245a7c60b825c2d1722cb12763df4dde03f"):
        raise AssertionError()
    if not (sha(summary) == "9929af7d313ea3d9bc51a68699d79197e1158e862f72bed2a40f3e7325e27852"):
        raise AssertionError()
    for filename, buf in [("residual.tsv", old), ("summary.json", summary)]:
        if not (f"{sha(buf)}  {filename}" in prior("MANIFEST.sha256").decode().splitlines()):
            raise AssertionError()
    for commit, doc, tsv in [(BEFORE, json.loads(summary), old),
                             (AFTER, json.loads((LEDGER / "summary.json").read_bytes()),
                              (LEDGER / "residual.tsv").read_bytes())]:
        raw, db = ledger.load_registry(commit)
        if not (doc["registry"]["commit"] == commit and doc["registry"]["sha256"] == sha(raw)):
            raise AssertionError()
        if not (doc["target"]["sha256"] == TARGET):
            raise AssertionError()
        report, rebuilt = ledger.classify(data, db)
        if not (rebuilt == tsv):
            raise AssertionError()
        if not (report["registry_node115_windows"] == doc["registry_node115_windows"]):
            raise AssertionError()
        hits = overlap(db)
        print(commit, sha(raw), report["registry_node115_windows"], "windows")
        print("residual.tsv", sha(rebuilt), "overlap", len(hits))
        if commit == BEFORE:
            if not (not hits):
                raise AssertionError()
            lines = old.splitlines(keepends=True)
            row, = [line for line in lines if line.startswith(b"0x14be160\t")]
            if not (lines[0] + row == (HERE / "original.tsv").read_bytes()):
                raise AssertionError()
            print(row.decode().rstrip())
        else:
            if not (ledger.project(db) == ledger.PROJECTION.read_bytes()):
                raise AssertionError()
            if not (not any(line.startswith(b"0x14be160\t") for line in rebuilt.splitlines())):
                raise AssertionError()
            owner, = hits
            if not (overlap(ledger.load_projection())[0]["end"] == HI):
                raise AssertionError()
        del db
    current, = overlap(visitor.load_registry(ROOT))
    rec, = visitor.verify()["records"]
    for key in ("id", "component", "target", "start", "end", "source", "target_body_sha256", "relocations"):
        if not (owner[key] == current[key]):
            raise AssertionError(key)
    if not ((current["start"], current["end"], current["id"]) == (LO, HI, rec["id"])):
        raise AssertionError()
    body = (HERE.parent / "bodies.bin").read_bytes()
    target = visitor.read_va(data, secs, LO, HI - LO)
    if not (sha(body) == current["source"]["body_sha256"]):
        raise AssertionError()
    if not (sha(target) == current["target_body_sha256"]):
        raise AssertionError()
    print(current["id"], "source", sha(body), "target", sha(target))
    print(sum(a == b for a, b in zip(body, target)), "/", len(body), "raw equal bytes")
    starts, _ = visitor.registry()
    for role, field, reason in [("call", "registered_window", "call"), ("jump_table", "entries", "table-entry 78")]:
        mutant = copy.deepcopy(rec)
        rel, = [r for r in mutant["relocations"] if r["role"] == role]
        if role == "call":
            rel[field] = "different-owner"
        else:
            rel[field][-1] += 1
        if not (visitor.check(mutant, body, data, secs, starts) == reason):
            raise AssertionError()
        print("rejected", reason)


if __name__ == "__main__":
    main()

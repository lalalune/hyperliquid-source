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
    assert sha(data) == TARGET
    print("Linux x86-64 #115", TARGET, flush=True)
    _, fdes, _ = fde_extents(data)
    fde, = [f for f in fdes if f["start"] == LO]
    assert (fde["section"], fde["end"], fde["fde"], fde["cie"], fde["lsda"], fde["index"]) == (
        ".text", HI, 0xcad6fc, 0xca6ed8, None, 1107)
    print("FDE", hex(fde["fde"]), "CIE", hex(fde["cie"]), "index", fde["index"], "no LSDA", flush=True)
    del fdes

    def prior(path):
        return ledger._git_show(BIRTH, str((LEDGER / path).relative_to(ROOT)))

    old = prior("residual.tsv")
    summary = prior("summary.json")
    assert sha(old) == "567c06d5fadcbbfb7e947787c2f46245a7c60b825c2d1722cb12763df4dde03f"
    assert sha(summary) == "9929af7d313ea3d9bc51a68699d79197e1158e862f72bed2a40f3e7325e27852"
    for filename, buf in [("residual.tsv", old), ("summary.json", summary)]:
        assert f"{sha(buf)}  {filename}" in prior("MANIFEST.sha256").decode().splitlines()
    for commit, doc, tsv in [(BEFORE, json.loads(summary), old),
                             (AFTER, json.loads((LEDGER / "summary.json").read_bytes()),
                              (LEDGER / "residual.tsv").read_bytes())]:
        raw, db = ledger.load_registry(commit)
        assert doc["registry"]["commit"] == commit and doc["registry"]["sha256"] == sha(raw)
        assert doc["target"]["sha256"] == TARGET
        report, rebuilt = ledger.classify(data, db)
        assert rebuilt == tsv
        assert report["registry_node115_windows"] == doc["registry_node115_windows"]
        hits = overlap(db)
        print(commit, sha(raw), report["registry_node115_windows"], "windows", flush=True)
        print("residual.tsv", sha(rebuilt), "overlap", len(hits), flush=True)
        if commit == BEFORE:
            assert not hits
            lines = old.splitlines(keepends=True)
            row, = [line for line in lines if line.startswith(b"0x14be160\t")]
            assert lines[0] + row == (HERE / "original.tsv").read_bytes()
            print(row.decode().rstrip(), flush=True)
        else:
            assert ledger.project(db) == ledger.PROJECTION.read_bytes()
            assert not any(line.startswith(b"0x14be160\t") for line in rebuilt.splitlines())
            owner, = hits
            assert overlap(ledger.load_projection())[0]["end"] == HI
        del db
    current, = overlap(visitor.load_registry(ROOT))
    rec, = visitor.verify()["records"]
    for key in ("id", "component", "target", "start", "end", "source", "target_body_sha256", "relocations"):
        assert owner[key] == current[key], key
    assert (current["start"], current["end"], current["id"]) == (LO, HI, rec["id"])
    body = (HERE.parent / "bodies.bin").read_bytes()
    target = visitor.read_va(data, secs, LO, HI - LO)
    assert sha(body) == current["source"]["body_sha256"]
    assert sha(target) == current["target_body_sha256"]
    print(current["id"], "source", sha(body), "target", sha(target), flush=True)
    print(sum(a == b for a, b in zip(body, target)), "/", len(body), "raw equal bytes", flush=True)
    starts, _ = visitor.registry()
    for role, field, reason in [("call", "registered_window", "call"), ("jump_table", "entries", "table-entry 78")]:
        mutant = copy.deepcopy(rec)
        rel, = [r for r in mutant["relocations"] if r["role"] == role]
        if role == "call":
            rel[field] = "different-owner"
        else:
            rel[field][-1] += 1
        assert visitor.check(mutant, body, data, secs, starts) == reason
        print("rejected", reason, flush=True)


if __name__ == "__main__":
    main()

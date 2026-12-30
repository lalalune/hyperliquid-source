"""Option guard + query lookup + Big check before the hand-off to 0x2a89500, node #115 0x2a890d0 (issue 3920, partial).

build.py --probe OBJDIR      print size and raw-equal bytes of the compiled function (used by negative.sh)
build.py --write OBJDIR      take the post-ThinLTO body from a save-temps build of harness/, write bodies.bin and census.json
build.py --register          write the packet shard (unmatched same-extent candidate) and pin the evidence digests
build.py --verify [--rebuild OBJDIR]
build.py --idiff             objdump both bodies (call/jump targets and rip displacements blanked) and print the line diff

The object reader and the byte comparison are those of RE-008-alt-state-decoders/census.py and tools/byte_progress.py.
The compiled body has the node length but is NOT equal outside relocations; verify checks that this is still so.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location("alt_state_census", ROOT / "research/work-items/RE-008-alt-state-decoders/census.py")
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)
START, END = 0x2a890d0, 0x2a892ea
MANGLED = "3Ctx1f"
COMPONENT = "exchange"
LABEL = ("unmatched same-extent candidate, partial: Option<u64> guard (Some(0) returns Ok), 0x60-byte query to lookup 0x27622f0 "
         "-> Result<Option<Big 0x118>, Code>, Err(0xc) when Big flag (+0x110) is set or Some(v) differs from Big +0x108 (Big "
         "L1Map at +0xb0 dropped inline), else hand-off 0x2a89500(st, &user, id, 3, &big, 0); flag/mismatch branch order and "
         "drop-path register choice differ (0x2a890d0)")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def compiled(objdir):
    hits = []
    for p in sorted(Path(objdir).glob("i890_bin-*.i890_dex-*.rcgu.o.rcgu.o")):
        obj = census.Obj(p)
        for name, body, rel, *_ in obj.funcs:
            if MANGLED in name and "i890_dex" in census.demangle([name])[0]:
                hits.append((name, body, [{"offset": o, "type": k, "addend": x} for o, k, _, x in rel]))
    assert len(hits) == 1, [h[0] for h in hits]
    return hits[0]


def measure(body, relocations):
    target = census.Target().read(START, END - START)
    r = census.byte_progress.compare(body, target, relocations)
    masked = {x["offset"] + i for x in relocations for i in range(4)}
    differ = sum(1 for i in range(min(len(body), len(target))) if i not in masked and body[i] != target[i])
    return target, r, differ


def probe(objdir):
    _, body, rel = compiled(objdir)
    if len(body) != END - START:
        print(len(body), "B, length differs from the node (538 B)")
        return
    _, r, differ = measure(body, rel)
    print(len(body), "B,", r["raw_equal_bytes"], "raw-equal,", differ, "bytes differ outside relocations")


def write(objdir):
    name, body, rel = compiled(objdir)
    target, r, differ = measure(body, rel)
    assert len(body) == END - START and not r["relocation_qualified"]
    w = {"start": START, "end": END, "component": COMPONENT, "label": LABEL, "symbol": census.demangle([name])[0],
         "offset": 0, "body_sha256": sha(body), "target_body_sha256": sha(target), "raw_equal_bytes": r["raw_equal_bytes"],
         "relocation_qualified": False, "bytes_differing_outside_relocations": differ, "relocations": rel}
    doc = {"target_sha256": census.SHA, "windows_total": 1, "bytes_total": END - START,
           "raw_equal_bytes": r["raw_equal_bytes"], "windows": [w]}
    (HERE / "bodies.bin").write_bytes(body)
    (HERE / "census.json").write_text(json.dumps(doc, separators=(",", ":")) + "\n", encoding="utf-8")
    show(doc)


def show(d):
    for w in d["windows"]:
        print(hex(w["start"]), w["end"] - w["start"], w["component"], w["raw_equal_bytes"], "raw-equal,",
              w["bytes_differing_outside_relocations"], "differ outside relocations,", len(w["relocations"]), "relocations")


def listing(data):
    import re
    import subprocess
    import tempfile
    with tempfile.NamedTemporaryFile(suffix=".bin") as f:
        f.write(data)
        f.flush()
        out = subprocess.run(["objdump", "-D", "-b", "binary", "-m", "i386:x86-64", "-M", "intel", "--no-show-raw-insn", f.name],
                             capture_output=True, text=True, check=True).stdout
    rows = []
    for line in out.splitlines():
        m = re.match(r"^\s*[0-9a-f]+:\s+(.*)$", line)
        if m:
            x = re.sub(r"\s+", " ", m.group(1)).strip()
            x = re.sub(r"^((?:call|j[a-z]+) )0x[0-9a-f]+$", r"\1T", x)
            x = re.sub(r"rip\+0x[0-9a-f]+", "rip+X", x)
            rows.append(re.sub(r" *#.*$", "", x))
    return rows


def idiff():
    import difflib
    body = (HERE / "bodies.bin").read_bytes()
    a, b = listing(census.Target().read(START, END - START)), listing(body)
    lines = [x for x in difflib.unified_diff(a, b, "node115", "rebuild", n=0, lineterm="") if x[:1] in "+-" and x[:3] not in ("+++", "---")]
    print(len(a), "node instructions,", len(b), "rebuild instructions,", len(lines), "differing lines")
    for x in lines:
        print(x)


def register():
    plan, d = json.loads((HERE / "plan.json").read_text(encoding="utf-8")), json.loads((HERE / "census.json").read_text(encoding="utf-8"))
    rel, index_path = HERE.relative_to(ROOT).as_posix(), ROOT / "research/byte-windows.json"
    index = json.loads(index_path.read_text(encoding="utf-8"))
    shard = "research/byte-windows/" + plan["shard"]
    rows = []
    for i, w in enumerate(d["windows"]):
        rows.append({"id": plan["prefix"] + format(w["start"], "x"), "label": w["label"], "component": w["component"],
                     "target": "node115", "start": w["start"], "end": w["end"], "target_body_sha256": w["target_body_sha256"],
                     "source": {"path": rel + "/bodies.bin", "encoding": "binary", "offset": w["offset"],
                                "length": w["end"] - w["start"], "body_sha256": w["body_sha256"]},
                     "source_kind": "first-party clean-room rebuild",
                     "boundary_basis": "Complete #115 .eh_frame FDE and post-ThinLTO STT_FUNC of equal length (same extent, not byte-identical)",
                     "evidence": rel + "/census.json",
                     "relocations": {"path": rel + "/census.json", "pointer": ["windows", i, "relocations"]}})
    (ROOT / shard).write_text(json.dumps({"schema_version": 1, "windows": rows}, separators=(",", ":")) + "\n", encoding="utf-8")
    if shard not in index["shards"]:
        index["shards"] = sorted(index["shards"] + [shard])
    for name in ("bodies.bin", "census.json"):
        index["evidence_sha256"][rel + "/" + name] = sha((HERE / name).read_bytes())
    index_path.write_text(json.dumps(index, separators=(",", ":")) + "\n", encoding="utf-8")
    print("registered", len(rows), "in", shard)


def verify(objdir=None):
    d = json.loads((HERE / "census.json").read_text(encoding="utf-8"))
    t = census.Target()
    assert t.fde.get(START) == END
    body = (HERE / "bodies.bin").read_bytes()
    (w,) = d["windows"]
    assert sha(body) == w["body_sha256"]
    target, r, differ = measure(body, w["relocations"])
    assert sha(target) == w["target_body_sha256"]
    assert r["raw_equal_bytes"] == w["raw_equal_bytes"] and differ == w["bytes_differing_outside_relocations"]
    assert not r["relocation_qualified"], "now relocation-qualified: drop the candidate label"
    if objdir:
        _, fresh, _ = compiled(objdir)
        assert sha(fresh) == w["body_sha256"], "rebuild does not reproduce the stored body"
        print("rebuild reproduces the stored body")
    show(d)
    return d


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--probe", metavar="OBJDIR")
    p.add_argument("--write", metavar="OBJDIR")
    p.add_argument("--register", action="store_true")
    p.add_argument("--verify", action="store_true")
    p.add_argument("--rebuild", metavar="OBJDIR")
    p.add_argument("--idiff", action="store_true")
    a = p.parse_args()
    if a.idiff:
        idiff()
    if a.probe:
        probe(a.probe)
    if a.write:
        write(a.write)
    if a.register:
        register()
    if a.verify:
        verify(a.rebuild)

"""Compare post-ThinLTO harness functions with #115 and check the names behind &str operands.

Uses the comparison of RE-008-alt-state-decoders/census.py and adds one check: a masked operand that names a
{pointer, length} pair in the harness must name a pair with the same length and text in the target.

census.py --write OBJDIR     write bodies.bin and census.json for the starts listed in plan.json
census.py --verify [--rebuild OBJDIR]
census.py --register
"""
import argparse, glob, importlib.util, json, struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
SHARED = HERE.parent / "RE-008-alt-state-decoders/census.py"
spec = importlib.util.spec_from_file_location("alt_state_census", SHARED)
shared = importlib.util.module_from_spec(spec)
spec.loader.exec_module(shared)
shared.HERE = HERE
PLAN = json.loads((HERE / "plan.json").read_text())
base_check = shared.operand_check
TEXTS = {}


def pair(obj, sym, addend):
    """Text of a harness {pointer, length} pair, or None when the operand is something else."""
    ref = obj.referent(sym, addend + 4)
    if ref is None:
        return None
    i, o, _ = ref
    s = obj.sections[i]
    if s["sh_flags"] & 4 or not s.name.startswith(".data.rel.ro"):
        return None
    rel = obj.relocs.get(i, {}).get(o)
    if rel is None:
        return None
    to = obj.referent(rel[1], rel[2])
    data = obj.bytes(i)
    if to is None or o + 16 > len(data):
        return None
    j, at, _ = to
    if obj.sections[j]["sh_flags"] & 5 or not obj.sections[j].name.startswith(".rodata"):
        return None
    n = struct.unpack_from("<Q", data, o + 8)[0]
    body = obj.bytes(j)[at:at + n]
    return body if 0 < n < 4096 and len(body) == n else None


def operand_check(t, obj, fn, start):
    c, bad, text = base_check(t, obj, fn, start)
    for off, kind, sym, addend in fn[2]:
        if kind not in shared.PC:
            continue
        want = pair(obj, sym, addend)
        if want is None or b"/src/" in want:      # Location paths differ by build directory
            continue
        dest = start + off - addend + struct.unpack("<i", t.read(start + off, 4))[0]
        at = t.rel.get(dest)
        n = struct.unpack("<Q", t.read(dest + 8, 8).ljust(8, b"\0"))[0]
        if at is None or n != len(want) or t.read(at, n) != want:
            bad.append((off, "text " + want[:40].decode("latin1")))
        else:
            c["text"] += 1
            text.append(want)
            TEXTS.setdefault(start, {})[off] = want.decode()
    return c, bad, text


def target_pair(t, at):
    """Text of the target {pointer, length} pair at an address."""
    n = struct.unpack("<Q", t.read(at + 8, 8).ljust(8, b"\0"))[0]
    return t.read(t.rel[at], n) if at in t.rel and n < 4096 else None


def write(objdir):
    shared.write(objdir)
    path = HERE / "census.json"
    doc = json.loads(path.read_text())
    for w in doc["windows"]:
        w["texts"] = [[o, s] for o, s in sorted(TEXTS[w["start"]].items())]
    path.write_text(json.dumps(doc, separators=(",", ":"), sort_keys=True) + "\n")


def verify(objdir=None):
    doc = shared.verify(objdir)
    t = shared.Target()
    for w in doc["windows"]:
        addend = {r["offset"]: r["addend"] for r in w["relocations"]}
        assert w["texts"], hex(w["start"])
        for off, want in w["texts"]:
            at = w["start"] + off - addend[off] + struct.unpack("<i", t.read(w["start"] + off, 4))[0]
            assert target_pair(t, at) == want.encode(), (hex(w["start"]), off)
    return doc


shared.operand_check = operand_check
base_candidates = shared.candidates
shared.candidates = lambda t, d, crate: {a: v for a, v in base_candidates(t, d, crate).items() if a in STARTS}
STARTS = {int(a, 16) for a in PLAN["starts"]}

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

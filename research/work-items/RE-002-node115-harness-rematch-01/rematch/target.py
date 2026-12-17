"""Node #115 image, unwind extents, current registry and destination checks."""
import bisect, collections, hashlib, json, re, struct, sys
from pathlib import Path
import os
HERE = Path(__file__).resolve()
ROOT = Path(os.environ.get("REMATCH_ROOT") or next(p for p in HERE.parents if (p / "tools/byte_progress.py").is_file()))
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections
from fde_extents import fde_extents
from byte_progress import relaxation_bytes
D = (ROOT / "artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(D).hexdigest() == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SEC = [s for s in sections(D) if s["flags"] & 2]
T = next(s for s in SEC if s["name"] == ".text")
SH = T["offset"] - T["address"]
FDE = {f["start"]: f["end"] for f in fde_extents(D)[1] if f["section"] == ".text"}
BYLEN = collections.defaultdict(list)
for a, b in FDE.items():
    BYLEN[b - a].append(a)
REL = {}
for s in SEC:
    if s["name"] == ".rela.dyn":
        for o, i, a in struct.iter_unpack("<QQq", D[s["offset"]:s["offset"] + s["size"]]):
            if i & 0xFFFFFFFF == 8:
                REL[o] = a


def at(va, n):
    for s in SEC:
        if s["address"] <= va and va + n <= s["address"] + s["size"] and s["name"] != ".tbss":
            if s["type"] == 8:
                return None
            o = s["offset"] + va - s["address"]
            return D[o:o + n]
    return None


def location(va):
    """(file, line, column) of a panic Location at va, else None."""
    p, raw = REL.get(va), at(va, 24)
    if p is None or raw is None:
        return None
    n, l, c = struct.unpack_from("<QII", raw, 8)
    s = at(p, n) if 4 < n < 300 and 0 < l < 100000 and 0 < c < 2000 else None
    return (s.decode("latin1"), l, c) if s and s.endswith(b".rs") else None


def texts(va):
    """Strings (pointer, length) held by the constant data at va."""
    out = []
    for slot in range(va, va + 48, 16):
        p, raw = REL.get(slot), at(slot + 8, 8)
        n = int.from_bytes(raw, "little") if raw else 0
        s = at(p, n) if p and 2 < n < 200 else None
        if s and all(32 <= c < 127 for c in s):
            out.append(s.decode())
        else:
            break
    return out


def code_equal(a, body, rels):
    """Equal code at target address a outside relocation fields; returns per-site destinations or None."""
    t = D[a + SH:a + SH + len(body)]
    if len(t) != len(body):
        return None
    mask, rows = set(), []
    for o, k, add, *_ in rels:
        f = set(range(o, o + 4))
        name = None
        if k in (41, 42) and t[o - 2:o] != body[o - 2:o]:
            for nm in ("gotpcrelx-mov-lea", "gotpcrelx-call"):
                w = relaxation_bytes(body, t, o, k, nm)
                if w:
                    name = nm; f |= w
            if not name:
                return None
        elif k in (19, 22):
            for nm in (("tlsgd-gd-le", "tlsgd-gd-ie") if k == 19 else ("gottpoff-ie-le",)):
                w = relaxation_bytes(body, t, o, k, nm)
                if w:
                    name = nm; f |= w
            if not name:
                return None
        elif k not in (2, 4, 9, 23, 41, 42):
            return None
        mask |= f
        rows.append((o, k, add, name))
    if any(x != y for i, (x, y) in enumerate(zip(body, t)) if x != y and i not in mask):
        return None
    return rows, len(body) - len(mask)


def dest(a, o, k, add, relax):
    """Address the target uses at this site (through the GOT when the site still loads from it)."""
    if k in (19, 22, 23):
        return None
    v = a + o + struct.unpack_from("<i", D, a + SH + o)[0]
    if k in (2, 4):
        return v - add
    v += 4
    return v if relax else REL.get(v)


def registry(ref=None):
    import subprocess
    if ref:
        g = lambda p: subprocess.run(["git", "-C", str(ROOT), "show", ref + ":" + p], capture_output=True, check=True).stdout
    else:
        g = lambda p: (ROOT / p).read_bytes()
    r = json.loads(g("research/byte-windows.json"))
    w = list(r["windows"])
    for s in r["shards"]:
        w += json.loads(g(s))["windows"]
    return [x for x in w if x["target"] == "node115"], r


def free(windows):
    iv = sorted((w["start"], w["end"]) for w in windows)
    st = [x[0] for x in iv]
    out = {}
    for a, b in FDE.items():
        i = bisect.bisect_left(st, b)
        if not i or iv[i - 1][1] <= a:
            out[a] = b
    return out

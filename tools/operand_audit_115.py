"""operand_audit.py PACKET_DIR OBJ_DIR...: check the content behind every relocated operand of a packet windows.

For each registry window whose evidence lies in PACKET_DIR, find the compiled function in the .o files under
OBJ_DIR (cargo with RUSTFLAGS=-C save-temps) that equals the target outside its own relocation fields, then compare
constants, strings, panic locations and pointer tables with what #115 loads. Run from the repository root.
A window passes when any byte-equal compiled function also has equal operand content.
"""
import sys, os, importlib.util, collections, struct
def _startswith_strict(value, prefix, *args):
    """startswith() that refuses an empty computed prefix.

    value.startswith(prefix) with a computed prefix that happens to
    be "" (or b"", an empty tuple, or a tuple containing "") matches
    every value: "anything".startswith("") is True, so a prefix that
    silently collapsed to empty -- a missing field, a stripped
    marker, an empty config entry -- turns this check into an
    unconditional pass instead of failing where the prefix was
    produced. Reject an empty prefix; a non-empty prefix (including
    a tuple of non-empty prefixes and the optional start/end slice
    arguments) delegates unchanged to value.startswith.
    """
    prefixes = prefix if isinstance(prefix, tuple) else (prefix,)
    if not prefixes or any(isinstance(p, (str, bytes)) and not p
                           for p in prefixes):
        raise ValueError(
            "startswith prefix is empty; refusing an unconditional "
            "match for %r" % (value,))
    return value.startswith(prefix, *args)


sys.path.insert(0, "tools")
import byte_progress
spec = importlib.util.spec_from_file_location("fclamp", "research/work-items/RE-004-i3908-qtys-finite-clamp-scale/build.py")
B = importlib.util.module_from_spec(spec)
spec.loader.exec_module(B)
pk = sys.argv[1].rstrip("/")
wins = [w for w in byte_progress.load_registry(".")["windows"] if w["target"] == "node115" and _startswith_strict(w["evidence"], pk + "/")]
T = B.Target()
PATHS = []
import re
PATH = re.compile(rb"[A-Za-z0-9_./-]+[.]rs")


def same_data(T, O, shn, off, va, depth=0):
    """Like build.same_data, but a source path that differs only before its crate directory is recorded, not failed."""
    d, rel = O.data(shn), dict((r[0], r) for r in O.rel.get(shn, []))
    flags, entry = O.H[shn][2], O.H[shn][9]
    end = d.index(b"\0", off) + 1 if flags & 0x20 else off + entry if flags & 0x10 else len(d)
    out, i, skip, line = [], off, set(), set()
    while i < end:
        if i in rel:
            nm, _, sh2, val, _ = O.syms[rel[i][2]]
            dst = T.rel.get(va + i - off)
            if sh2 == 0 or O.names[sh2].startswith(".text"):
                out.append(dict(pointer_to=nm))
            else:
                src = O.data(sh2)[val + rel[i][3]:][:300]
                tgt = T.at(dst, 300) if isinstance(dst, int) else b""
                ps, pt = PATH.match(src), PATH.match(tgt)
                if ps and pt:
                    a, b = ps.group(), pt.group()
                    ta, tb = a.split(b"/src/")[-1], b.split(b"/src/")[-1]
                    if ta != tb or not a.startswith(b"/") and a != b:
                        raise AssertionError("LOCATION file %s:%s, #115 has %s:%s" % (a.decode(), struct.unpack("<II", d[i + 16:i + 24]), b.decode(), struct.unpack("<II", T.at(va + i - off + 16, 8))))
                    if a != b:
                        PATHS.append((a.decode(), b.decode()))
                    skip.add(i + 8)
                    line.add(i + 16)
                else:
                    # Like build.same_data: the target slot must hold a
                    # relocated #115 address (T.rel also stores ("sym", n)
                    # for symbol relocations, and nothing for an
                    # unrelocated slot), and pointer chasing is bounded.
                    # Without this, a symbol-relocated or cyclic operand
                    # crashed the whole audit with TypeError/RecursionError
                    # instead of the per-window OPERAND MISMATCH the caller
                    # records for AssertionError.
                    if not isinstance(dst, int) or depth >= 4:
                        raise AssertionError(
                            "operand target at %#x is not a relocated #115 "
                            "address within depth 4: %r" % (va + i - off, dst))
                    out += same_data(T, O, sh2, val + rel[i][3], dst, depth + 1)
            i += 8
        elif i in skip:
            i += 8
        else:
            j = i
            while j < end and j not in rel and j not in skip and (j == i or j not in line):
                j += 1
            got = T.at(va + i - off, j - i)
            if i in line and got[:8] != d[i:i + 8]:
                raise AssertionError("LOCATION line/column %s, #115 has %s" % (struct.unpack("<II", d[i:i + 8]), struct.unpack("<II", got[:8])))
            if got != d[i:j]:
                k = next((n for n in range(min(len(got), j - i)) if got[n] != d[i + n]), min(len(got), j - i))
                raise AssertionError("data differs at %#x (+%#x of %d B): source %s target %s" % (va + i - off, k, j - i, d[i + k:j][:24].hex(), got[k:][:24].hex()))
            out.append(dict(bytes=j - i))
            i = j
    return out


def audit_exit(wins, found):
    """1 when any window mismatched or no compiled function was found for it."""
    bad = [v for v in found.values() if v[0] != "ok"]
    return 1 if bad or len(found) < len(wins) else 0


B.same_data = same_data
want = collections.defaultdict(list)
for w in wins:
    want[w["end"] - w["start"]].append(w)
objs = []
for d in sys.argv[2:]:
    for root, dirs, files in os.walk(d):
        objs += [os.path.join(root, f) for f in files if f.endswith(".o")]
found = dict()
for f in sorted(set(objs)):
    try:
        O = B.Obj(f)
    except Exception:
        continue
    names = collections.Counter(s[0] for s in O.syms if s[2])
    for name, info, shn, val, sz in O.syms:
        if info % 16 != 2 or not shn or sz not in want or names[name] != 1:
            continue
        body, rel = O.func(name)
        mask = set(r[0] + k for r in rel for k in range(4))
        for w in want[sz]:
            if found.get(w["id"], ("",))[0] == "ok":
                continue
            t = T.at(w["start"], sz)
            if all(body[i] == t[i] or i in mask for i in range(sz)):
                try:
                    found[w["id"]] = ("ok", name, len(B.operands(T, O, w, rel)))
                except AssertionError as e:
                    found.setdefault(w["id"], ("OPERAND MISMATCH", name, str(e)))
for w in wins:
    print(hex(w["start"]), w["end"] - w["start"], w["id"], *found.get(w["id"], ("no compiled function found",)))
for a, b in sorted(set(PATHS))[:20]:
    print("path prefix differs:", a, "->", b)
bad = [v for v in found.values() if v[0] != "ok"]
loc = sum(1 for v in bad if v[2].startswith("LOCATION"))
missing = len(wins) - len(found)
print("windows", len(wins), "checked", len(found), "mismatches", len(bad), "of which panic-location file only", loc, "missing", missing)
# A check whose verdict is only printed passes every caller that
# reads the exit status: a mismatch, and a window no compiled
# function was found for, are failures, not a clean audit.
sys.exit(audit_exit(wins, found))

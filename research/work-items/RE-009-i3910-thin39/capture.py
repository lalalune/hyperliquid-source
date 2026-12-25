"""Project the rustc/ThinLTO ET_RELs without opening the executable."""
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT/"tools"))
import unwind_compare_115 as u

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SPAWN, ARG, NEW, WRITE = 0x5c84a40, 0x5c94bb0, 0x5c94cb0, 0x5ca5110
ANY, UTF, TRACE, DEBUG, DISPLAY = 0x14566a0, 0x262d990, 0x5c8afb0, 0x5ca7ea0, 0x5ca84b0
LENGTH = dict(zip((SPAWN, ARG, NEW, WRITE, ANY, UTF, TRACE, DEBUG, DISPLAY),
                  (9849, 242, 885, 657, 1073, 221, 412, 1237, 631), strict=True))


def check(ok, message):
    u.require(bool(ok), message)


def sha(data):
    return sha256(data).hexdigest()


def encode(row):
    return (json.dumps(row, indent=2, sort_keys=True)+"\n").encode()


def frame(rec):
    return {k: v.hex() if isinstance(v, bytes) else list(v) if isinstance(v, tuple) else v
            for k, v in rec.items() if k in u.FIELDS}


def historical():
    output = {}
    for item in json.loads((HERE/"prior.json").read_bytes()):
        row = item["row"]
        while "prior_candidate" in row:
            row = row["prior_candidate"]
        # Only the unlinked compiler source is an input. Never use prior placements.
        h = row["source"]["body_sha256"]
        check(h not in output and row["end"] - row["start"] == LENGTH[row["start"]], "prior range")
        output[h] = row["start"]
    check(set(output.values()) == LENGTH.keys(), "nine original sections")
    return output


def extract(directory):
    old = historical()
    units, defs, content, roots = {}, defaultdict(set), {}, {}
    objects = {}
    for j, path in enumerate(sorted(directory.glob("*.o"))):
        unit = str(j)
        o = objects[unit] = u.Object(path.read_bytes())
        units[unit] = dict(file=path.name, sha256=sha(o.data))
        for name, typ, i, at, size in o.syms:
            if typ in (1, 2) and i and o.text(name):
                defs[o.text(name)].add((f"{unit}.{i}", at))

    for unit, o in objects.items():
        functions = {i: names for names, i, k, n in o.functions()
                     if not k and n == len(o.section(i))}
        for i, (_, typ, flags, _, _, length, _, _, alignment, ent) in enumerate(o.sh):
            name = o.section_name(i)
            if not length or (i not in functions and not name.startswith((".data.", ".bss.", ".rodata."))):
                continue
            key, b = f"{unit}.{i}", o.section(i)
            aliases = functions.get(i)
            rec = content[key] = dict(name=name, align=alignment, size=length, flags=flags, ent=ent)
            if aliases is None:
                rec["raw"] = b.hex()
            else:
                rec["symbols"] = aliases
                rec["sha256"] = h = sha(b)
                if h in old:
                    a = hex(old[h])
                    check(a not in roots and LENGTH[old[h]] == len(b), "one complete root")
                    roots[a] = key
                    rec.update(raw=b.hex(), unwind=frame(o.frame(i, 0)))
            fields = rec["fields"] = []
            for off, (kind, ref, ad) in sorted(o.relocations(i).items()):
                nm, _, sec, v, _ = o.syms[ref]
                sym = o.symbol(ref)
                x = f"{unit}.{sec}" if sec else None
                if not sec and len(defs[o.text(nm)]) == 1:
                    [(x, v)] = defs[o.text(nm)]
                fields.append([off, kind, ad, x, v, sym])
                if key in roots.values():
                    check(kind in (2, 4, 9) and b[off:off+4] == bytes(4), "unlinked disp32")
    check(len(roots) == len(LENGTH) and sum(len(content[v]["fields"]) for v in roots.values()) == 403,
          "complete root profile")
    check(all(x in content or x is None for key in roots.values() for _, _, _, x, _, _ in
              content[key]["fields"]), "root references")
    return dict(units=units, content=content, roots=roots)

"""Static reconstructions of #115 Storage dependencies from historical unlinked objects."""
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
sys.path.insert(0, str(ROOT/"tools"))
import unwind_compare_115 as u

NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ROOTS = (0x14cbdd0, 0x14ce760, 0x14fcb40, 0x1531e10, 0x1539de0, 0x1536620,
         0x15366a0, 0x51c3960, 0x14c3950, 0x2009c20, 0x26b3210, 0x2781b80,
         0x2abb810, 0x26a7a70, 0x1769c30, 0x4e39e40, 0x4e3a980, 0x4e3ab60,
         0x4e3c1e0, 0x14cb740, 0x1533e80, 0x38f8cd0)


def check(ok, msg):
    u.require(bool(ok), msg)


def sha(b):
    return sha256(b).hexdigest()


def encode(o):
    return (json.dumps(o, indent=1, sort_keys=True)+"\n").encode()


def source(s, n):
    b = (ROOT/s["path"]).read_bytes()
    if s["encoding"] == "hex":
        b = bytes.fromhex(b.decode())
    else:
        check(s["encoding"] == "binary", "compiler encoding")
    pos = s["offset"]
    code = b[pos:pos+n]
    check(len(code) == n and sha(code) == s["body_sha256"], "compiler section")
    return code


def reference(doc):
    if isinstance(doc, list) or "path" not in doc:
        return doc
    v = json.loads((ROOT/doc["path"]).read_bytes())
    for k in doc["pointer"]:
        v = v[k]
    return v


def compile_inputs():
    out = {}
    for label, entry in json.loads((HERE/"inputs.json").read_bytes()).items():
        s = entry["source"]
        code = source(s, s["length"])
        fields, seen = [], set()
        for f in reference(entry["relocations"]):
            k, kind, ad = f["offset"], f.get("kind", f.get("type")), f["addend"]
            check(0 <= k <= len(code)-4 and kind in (2, 4, 9) and ad == -4 and
                  not seen.intersection(range(k, k+4)) and f.get("width", 4) == 4 and
                  code[k:k+4] == bytes(4), "zero and disjoint relocation")
            seen.update(range(k, k+4))
            fields.append([k, kind, ad])
        out[int(label, 16)] = dict(raw=code.hex(), fields=fields, length=len(code))
    check(tuple(out) == ROOTS, "scope")
    return out


def hidden(compiled, fill):
    data = bytearray((ROOT/u.TARGET).read_bytes())
    check(sha(data) == NODE == u.SHA256, "node #115")
    text = next(s for s in u.sections(data) if s["name"] == ".text")
    for a, row in compiled.items():
        i, n = a+text["offset"]-text["address"], row["length"]
        data[i:i+n] = bytes([fill])*n
    t = u.Image(bytes(data), u.TARGET_NAMES)
    for a, row in compiled.items():
        n = row["length"]
        check(t.body(a, n) == bytes([fill])*n and t.fdes.pop(a)["end"] == a+n,
              "redacted root with complete FDE")
    return t

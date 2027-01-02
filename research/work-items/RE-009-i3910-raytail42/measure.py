"""First byte comparison after both exterior-only fills."""

import json
import struct

from witness import HERE, TARGET, require, sha, u

def _strict_object_pairs_265_0004(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



FROZEN = "d051725db0e1be88868e07be99432c99b4464d4fc92d3763755ff308a487d9a2"


def read_body(w):
    s = w["source"]
    with open(s["path"], "rb") as fp:
        fp.seek(s["offset"])
        code = fp.read(s["length"])
    require(sha(code) == s["body_sha256"] and len(code) == w["end"] - w["start"], "source")
    return code


def fields(w):
    r = w["relocations"]
    with open(r["path"], "rb") as fp:
        o = json.load(fp, object_pairs_hook=_strict_object_pairs_265_0004)
    for key in r["pointer"]:
        o = o[key]
    return o


def apply(a, code, proposals):
    result = bytearray(code)
    for r in proposals:
        if r["destination"] is None:
            continue
        # The forecast stores final effective addresses, including all
        # symbol offsets, not pre-link symbol bases or object addends.
        k = r["offset"]
        struct.pack_into("<i", result, k, int(r["destination"], 16) - (a + k + 4))
    return bytes(result)


def results():
    b = (HERE / "forecast.json").read_bytes()
    require(sha(b) == FROZEN, "forecast pin")
    rows = json.loads(b, object_pairs_hook=_strict_object_pairs_265_0004)["rows"]
    e = u.load_target()
    require(u.SHA256 == TARGET, "ELF")
    for w in json.loads((HERE / "previous.json").read_bytes(), object_pairs_hook=_strict_object_pairs_265_0004):
        a = w["start"]
        group = [r for r in rows if r["root"] == hex(a)]
        fs = fields(w)
        require([(v["offset"], v.get("kind", v.get("type"))) for v in fs] ==
                [(r["offset"], r["kind"]) for r in group], "field inventory")
        code = read_body(w)
        target = e.body(a, len(code))
        require(e.fdes[a]["end"] == a + len(code) and sha(target) == w["target_body_sha256"], "FDE")
        yield w, group, fs, target, apply(a, code, group)


if __name__ == "__main__":
    for w, group, fs, target, candidate in results():
        a = w["start"]
        errors = []
        withheld = []
        for r in group:
            k = r["offset"]
            dest = hex(a + k + 4 + struct.unpack_from("<i", target, k)[0])
            if not r["destination"]:
                withheld.append((k, dest in r["diagnostic"]))
            elif r["destination"] != dest:
                errors.append((k, r["destination"], dest))
        print(hex(a), sum(x == y for x, y in zip(candidate, target)), "/", len(target),
              "miss", errors, "withheld", withheld)

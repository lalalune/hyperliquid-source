"""Replay the node proof and inspect the archived or newly rebuilt comparison matrix."""
from copy import deepcopy
import json
from pathlib import Path
import struct
import sys

from audit import audit, reject
from bracket import B, Image, NODE, ROOT, blind, digest, order, require
from matrix import verify
from mutate import MODES


HERE = Path(__file__).resolve().parent


def printed(p):
    return json.loads(p.read_text(encoding="utf-8"))


def callers(ref):
    """Compare fresh linked caller bytes outside the real post-LTO relocation fields."""
    node = Image(NODE.read_bytes())
    original = printed(ROOT / "natural.json")
    require(digest(node.data) == original["target"] == blind.SHA and
            original["mode"] == "natural", "target or provenance")
    records = {int(v["start"], 16): v for v in original["records"]}
    source = {int(v["start"], 16): v for v in original["links"]}
    result = []
    for k, a in blind.NAMES.items():
        expected = bytes.fromhex(source[a]["object"])
        body = bytes.fromhex(ref["callers"][k])
        desc = ref["link"]["callers"][k]
        n = blind.EXCLUDE[a]
        captured = node.body(a, n)
        require(len(body) == len(expected) == desc["size"] == n, "linked code extent")
        rel = records[a]["fields"]
        blank = {j for f in rel for j in range(f["offset"], f["offset"] + 4)}
        require(len(blank) == 4*len(rel) and max(blank) < n, "overlapping fields")
        require(all(expected[i] == 0 for i in blank), "nonzero compiler displacement")
        require(all(body[i] == captured[i] == expected[i] for i in range(n) if i not in blank),
                "caller opcode or non-field change")
        for f in desc["fields"]:
            at = f["offset"]
            obj, = [r for r in rel if r["offset"] == at]
            require((obj["kind"], obj["addend"], obj["class"]) == (2, -4, "position"),
                    "different compiler role")
            require(body[at-3:at+4].hex() == f["lea"] and
                    int(desc["address"], 16)+at+4+struct.unpack_from("<i", body, at)[0] ==
                    int(f["address"], 16), "unbound probe displacement")
        result.append(dict(start=hex(a), bytes=n, fields=len(rel), nonfields=n-len(blank),
                           raw_equal=sum(x == y for x, y in zip(body, captured, strict=True))))
    return result


def matrix_controls(rows):
    bad = deepcopy(rows)
    bad[MODES[0]]["changes"].append([0, 0x7f, 0])
    reject(lambda: verify(bad))
    bad = deepcopy(rows)
    bad[MODES[1]]["link"]["callers"]["checkpoint_shard"]["fields"][0]["location"][1] += 1
    reject(lambda: verify(bad))
    bad = deepcopy(rows)
    bad["repeat"]["sections"][".eh_frame"][1] = "0"*64
    reject(lambda: verify(bad))
    bad = deepcopy(rows["natural"])
    k = "checkpoint_shard"
    body = bytearray.fromhex(bad["callers"][k])
    body[0] ^= 1
    bad["callers"][k] = body.hex()
    reject(lambda: callers(bad))


def main(path):
    matrix = printed(path)
    natural = matrix["natural"]
    summary = verify(matrix)
    require(order(natural["link"]) == order(printed(B/"natural.link.json")), "compiler order changed")
    actual = audit(natural["link"])
    require(actual == printed(HERE/"node.json"), "node evidence changed")
    print("Linux node #115", actual["node"])
    print("Code-only projection invariant after erasing 1,793 caller bytes, five data sections",
          "and", actual["removed_relocations"], "dynamic relocations outside the FDE filter")
    print("Hub interval", *actual["bracket"]["interval"], "marker", actual["bracket"]["marker"])
    print("Exterior users of the 14 filename slots", sum(map(len, actual["exterior"].values())),
          "rejected numerical matches", len(actual["rejected_displacements"]))
    print("Controls", actual["controls"])
    print("Natural release callers", callers(natural))
    print("Comparison against all nine rebuilds", summary)
    matrix_controls(matrix)
    print("Rejected extra ELF change, shifted record, changed repeat CFI and changed caller")
    print("All five source positions remain conditional. No reference or registry promotion.")


if __name__ == "__main__":
    main(Path(sys.argv[1]) if len(sys.argv) == 2 else HERE/"matrix.json")

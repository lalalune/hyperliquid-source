"""Print records.json: FDE, callers, controls and source symbol (run after rebuild.py --build, from the repository root)."""
import json

def _strict_object_pairs_265_0004(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj


P = "research/work-items/RE-008-node115-consensus-vecdeque-iter-bytes/"
d = json.load(open(P + "records.json"), object_pairs_hook=_strict_object_pairs_265_0004)
for r in d["records"]:
    print(hex(r["start"]), hex(r["end"]), r["source_symbol"])
    print(" fde", json.dumps(r["fde"]))
    print(" callers", [hex(c["pc"]) for c in r["direct_callers"]])
    print(" relocations", r["relocations"])
    for c in r["controls"]:
        print(" control", c["name"], "present", c["present"], "length", c.get("source_length"),
              "qualified", (c.get("comparison") or {}).get("relocation_qualified"))

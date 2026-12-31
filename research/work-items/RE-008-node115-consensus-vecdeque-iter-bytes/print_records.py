"""Print records.json: FDE, callers, controls and source symbol (run after rebuild.py --build, from the repository root)."""
import json
P = "research/work-items/RE-008-node115-consensus-vecdeque-iter-bytes/"
d = json.load(open(P + "records.json"))
for r in d["records"]:
    print(hex(r["start"]), hex(r["end"]), r["source_symbol"])
    print(" fde", json.dumps(r["fde"], sort_keys=True))
    print(" callers", [hex(c["pc"]) for c in r["direct_callers"]])
    print(" relocations", r["relocations"])
    for c in r["controls"]:
        print(" control", c["name"], "present", c["present"], "length", c.get("source_length"),
              "qualified", (c.get("comparison") or {}).get("relocation_qualified"))

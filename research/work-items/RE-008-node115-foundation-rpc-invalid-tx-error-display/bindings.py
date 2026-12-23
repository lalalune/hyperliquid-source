"""Print the jump-table arms and every relocation field role of records.json. Run from the repository root."""
import json
r = json.load(open("research/work-items/RE-008-node115-foundation-rpc-invalid-tx-error-display/records.json"))["records"][0]
t, = [b for b in r["bindings"] if b["role"] == "jump-table"]
print("arms", [hex(a) for a in t["arms"]])
for b in r["bindings"]:
    if b["role"] != "jump-table":
        print(hex(b["offset"]), b["role"], repr(b.get("text") or b.get("symbol") or hex(b.get("target_slot", 0))), hex(b.get("target", 0)))

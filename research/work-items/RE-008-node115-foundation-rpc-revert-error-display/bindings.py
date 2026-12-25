"""Print the every relocation field role of records.json. Run from the repository root."""
import json
r = json.load(open("research/work-items/RE-008-node115-foundation-rpc-revert-error-display/records.json"))["records"][0]
for b in r["bindings"]:
    if b["role"] != "jump-table":
        print(hex(b["offset"]), b["role"], repr(b.get("text") or b.get("symbol") or hex(b.get("target_slot", 0))), hex(b.get("target", 0)))

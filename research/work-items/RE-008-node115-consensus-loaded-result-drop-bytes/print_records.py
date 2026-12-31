import json
P = "research/work-items/RE-008-node115-consensus-loaded-result-drop-bytes/"
for r in json.load(open(P + "records.json"))["records"]:
    print(hex(r["start"]), hex(r["end"]), r["source_symbol"])
    for x, s in zip(r["target_relocation_destinations"], r["source_relocation_symbols"]):
        print(" reloc", json.dumps(x, sort_keys=True), s)
    for c in r["controls"]:
        print(" control", c["name"], c.get("present"), (c.get("comparison") or dict()).get("relocation_qualified"))

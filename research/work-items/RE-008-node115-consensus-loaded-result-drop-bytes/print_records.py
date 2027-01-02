import json

def _strict_object_pairs_265_0004(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj


P = "research/work-items/RE-008-node115-consensus-loaded-result-drop-bytes/"
for r in json.load(open(P + "records.json"), object_pairs_hook=_strict_object_pairs_265_0004)["records"]:
    print(hex(r["start"]), hex(r["end"]), r["source_symbol"])
    for x, s in zip(r["target_relocation_destinations"], r["source_relocation_symbols"]):
        print(" reloc", json.dumps(x), s)
    for c in r["controls"]:
        print(" control", c["name"], c.get("present"), (c.get("comparison") or dict()).get("relocation_qualified"))

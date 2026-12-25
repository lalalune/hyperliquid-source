"""Check both boxed ErrorImpl tables, retaining immediate callee disagreements."""
from model41 import only, require, same
from dispatch41 import identity, trait


def tables(v, prediction, row, label, extra):
    results = {}
    for name in ("format", "integer"):
        addr = only(int(rec["destination"], 16) for rec in prediction["windows"] if rec["role"] == name+".boxed")
        model = row["groups"][name]["outer"]
        trait(v, addr, model)
        selected = {}
        for key, method in sorted(extra["tables"][name].items(), key=lambda x: int(x[0])):
            off = int(key)
            start = v.dynamic[addr+off]
            choices = v.code(method)
            hit = start in choices
            same(hit, (label, off) != ("4", 0), "slot shape or recorded dissent")
            same(method["symbol"], model["slots"][key])
            info = dict(method=hex(start), compiled=method["size"], observed=v.extents[start],
                        matched=hit, choices=len(choices), masked=method["fields"])
            if "child" in method:
                if off == 0:
                    p = v.edge(start, 11, b"\xe9")
                else:
                    same(off, 24)
                    slot = v.edge(start, 2, b"\xff\x25")
                    info["got"] = hex(slot)
                    p = v.dynamic[slot]
                targets = v.code(method["child"])
                require(p in targets, "drop or Debug child shape")
                info.update(child=hex(p), child_size=v.extents[p], child_choices=len(targets),
                            child_masks=method["child"]["fields"])
            elif off == 56:
                p = identity(v, start)
                same(p, v.identity(model["type_id"]), "wrong outer TypeId")
                info.update(literal=hex(p))
            elif off == 64:
                p = v.memory_operand(start, 3)
                same(v.read(p, 40), bytes.fromhex(model["description"]["literal"]), "description")
                info.update(literal=hex(p))
            else:
                require(not hit or not method["fields"], "unclassified method")
            selected[key] = info
        same(set(map(int, selected)), {0, 24, 32, 48, 56, 64, 72, 80})
        results[name] = dict(table=hex(addr), display=hex(v.dynamic[addr+40]), methods=selected)
    return results

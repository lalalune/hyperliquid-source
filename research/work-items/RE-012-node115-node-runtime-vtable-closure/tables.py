"""Print the two README tables from the #115 ELF: listed vtables with one method and align 8 whose method has no
window (boxed-future shape), and the tokio task vtable words around the two inventory functions outside vtables."""
import csv, gzip, json, struct
from pathlib import Path
import verify

PACKET = Path(__file__).resolve().parent


def main():
    tro = verify.tro
    blob = tro.ELF.read_bytes()
    sec = tro.sections(blob)
    rel = tro.relative(blob, sec)
    ra, ro, rs = sec[".data.rel.ro"]
    q = lambda va: struct.unpack("<Q", blob[ro + va - ra: ro + va - ra + 8])[0]
    owners = {r["start_va"]: r for r in csv.DictReader(gzip.open(verify.OWNERS, "rt"), delimiter="\t")}
    slots = list(csv.DictReader((PACKET / "slots.tsv").open(), delimiter="\t"))
    vt = {r["vtable_va"]: r for r in csv.DictReader((PACKET / "vtables.tsv").open(), delimiter="\t")}
    print("vtable\tsize\talign\tdrop\tdrop_owner\tmethod\tmethod_window_or_owner")
    for v, r in vt.items():
        mine = [s for s in slots if s["vtable_va"] == v]
        meth = [s for s in mine if s["slot"] != "drop"]
        if r["align"] != "8" or len(meth) != 1 or not any(not s["window_id"] for s in mine):
            continue
        drop = [s for s in mine if s["slot"] == "drop"]
        d = drop[0] if drop else None
        m = meth[0]
        print("\t".join([v, r["size"], r["align"], d["target"] if d else "0",
                         (d["component"] or owners.get(d["target"], {}).get("owner", "")) if d else "",
                         m["target"], m["window_id"] or owners.get(m["target"], {}).get("owner", "")]))
    summary = json.loads((PACKET / "summary.json").read_text())
    print("slot0\ttarget\trelocated_words_0_6\tword7\tword8\tword9")
    for f in summary["of_those_outside_listed_vtables_inventory"]:
        s, = summary["data_rel_ro_slots_of_those"][f]
        s = int(s, 16)
        print("\t".join([hex(s), hex(rel[s]), str(sum((s + 8 * i) in rel for i in range(7))),
                         hex(q(s + 56)), hex(q(s + 64)), hex(q(s + 72))]) + "\t(word 7..9 relocated: %s)"
              % [((s + 8 * i) in rel) for i in (7, 8, 9)])


if __name__ == "__main__":
    main()

"""Check registered data extents and print both README tables from the #115 ELF: listed vtables with one method and align 8 whose method has no
window (boxed-future shape), and the tokio task vtable words around the two inventory functions outside vtables."""
import csv, gzip, hashlib, json, struct
from pathlib import Path
import verify

PACKET = Path(__file__).resolve().parent


def data_coverage(blob, ra, ro, rel, vt, slots):
    """Check each complete candidate against registered data, separately from function coverage."""
    reg = json.loads((verify.ROOT / "research/data-windows.json").read_bytes())
    found = {}
    for file in ["research/data-windows.json", *reg["shards"]]:
        for win in json.loads((verify.ROOT / file).read_bytes())["data_windows"]:
            key = hex(win["address"])
            if key in vt and win["target"] == "node115" and win["section"] == ".data.rel.ro":
                if key in found:
                    raise ValueError("duplicate data start " + key)
                found[key] = win

    total = covered = 0
    missing = []
    for key, row in vt.items():
        addr = int(key, 16)
        fields = [r for r in slots if r["vtable_va"] == key]
        count = sum(r["slot"] != "drop" for r in fields)
        size = 24 + 8 * count
        total += size
        if len(fields) != int(row["slots"]) or count == 0:
            raise ValueError("inconsistent vtable " + key)
        for r in fields:
            pos = 0 if r["slot"] == "drop" else 24 + 8 * int(r["slot"])
            if pos >= size or rel.get(addr + pos) != int(r["target"], 16):
                raise ValueError("slot at wrong offset " + key)
        if key not in found:
            missing.append(key)
            continue
        win = found[key]
        off = ro + addr - ra
        if win["size"] != size or hashlib.sha256(blob[off:off+size]).hexdigest() != win["target_body_sha256"]:
            raise ValueError("data extent or digest " + key)
        covered += size
    print("Exact data windows", len(found), "of", len(vt), "bytes", covered, "of", total)
    print("Missing data windows", *missing)


def main():
    tro = verify.tro
    blob = tro.ELF.read_bytes()
    if hashlib.sha256(blob).hexdigest() != tro.SHA:
        raise ValueError("node #115 digest")
    sec = tro.sections(blob)
    rel = tro.relative(blob, sec)
    ra, ro, rs = sec[".data.rel.ro"]
    q = lambda va: struct.unpack("<Q", blob[ro + va - ra: ro + va - ra + 8])[0]
    owners = {r["start_va"]: r for r in csv.DictReader(gzip.open(verify.OWNERS, "rt"), delimiter="\t")}
    slots = list(csv.DictReader((PACKET / "slots.tsv").open(), delimiter="\t"))
    vt = {r["vtable_va"]: r for r in csv.DictReader((PACKET / "vtables.tsv").open(), delimiter="\t")}
    data_coverage(blob, ra, ro, rel, vt, slots)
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

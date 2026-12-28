"""Rust vtables in .data.rel.ro that hold a first-party node-runtime function, and whether every slot target is compared.

Adapted from RE-001-node115-foundation-vtable-closure/verify.py (same vtable rule, component node-runtime). Functions
that the node-runtime inventory (RE-012-node115-node-runtime-function-inventory/inventory.tsv, sets B and C) counts but
that have no window are reported when any .data.rel.ro slot points at them.

Reads the #115 ELF as data (never runs it). A Rust vtable is [drop_in_place or 0, size, align, method...]. Pointer
slots are the R_X86_64_RELATIVE places of .rela.dyn; size and align are plain words. A relocated slot followed by two
plain words whose second is a power of two up to 64 (and first below 1 MiB) starts a vtable; method slots run while
the next word is relocated, points at an .eh_frame function start, and does not itself start a vtable.
At a possible [method, 0, size] spanning adjacent tables, prefer the flanking headers. Separate
caller evidence for all six affected starts is in RE-012-i3927-formatter-boundaries.

--seed     rebuild vtables.tsv: every vtable with a slot that points at a first-party (no dependency)
           node-runtime window or at an unregistered inventory function (sets B and C).
(default)  re-derive each listed vtable from the ELF, look every slot target up in the current registry (any
           component) and write slots.tsv and summary.json (to --out DIR if given).
"""
import csv, gzip, hashlib, importlib.util, json, struct, sys
from pathlib import Path
from hashlib import sha256

PACKET = Path(__file__).resolve().parent

MANIFEST_EXTERNAL = frozenset()


def manifest_entries(text, external=frozenset()):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet
    other than an explicitly pinned external entry."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith('#'):
            continue
        digest, sep, name = line.partition('  ')
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f'malformed MANIFEST line: {line!r}')
        if (name.startswith('/') or '..' in name.split('/')) and name not in external:
            raise ValueError(f'MANIFEST name escapes the packet: {name!r}')
        if name in entries:
            raise ValueError(f'duplicate MANIFEST entry: {name!r}')
        entries[name] = digest
    return entries


def check_manifest():
    entries = manifest_entries((PACKET / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(PACKET).as_posix() for p in PACKET.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((PACKET / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')

ROOT = PACKET.parents[2]
_spec = importlib.util.spec_from_file_location(
    "tro", ROOT / "research/work-items/RE-001-node115-foundation-type-reader-owners/verify.py")
tro = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tro)
OWNERS = ROOT / "research/work-items/RE-001-node115-function-owners/owners.tsv.gz"
INVENTORY = ROOT / "research/work-items/RE-012-node115-node-runtime-function-inventory/inventory.tsv"
COMPONENT = "node-runtime"
ALIGN = (1, 2, 4, 8, 16, 32, 64)


def main():
    check_manifest()
    out = Path(sys.argv[sys.argv.index("--out") + 1]) if "--out" in sys.argv else PACKET
    blob = tro.ELF.read_bytes()
    assert hashlib.sha256(blob).hexdigest() == tro.SHA
    sec = tro.sections(blob)
    rel = tro.relative(blob, sec)
    ra, ro, rs = sec[".data.rel.ro"]
    owners = {}
    for r in csv.DictReader(gzip.open(OWNERS, "rt"), delimiter="\t"):
        owners[int(r["start_va"], 16)] = r
    fn = set(owners)

    def q(va):
        return struct.unpack("<Q", blob[ro + va - ra: ro + va - ra + 8])[0]

    def header(s):
        return (ra <= s and s + 24 <= ra + rs and (s + 8) not in rel and (s + 16) not in rel
                and q(s + 16) in ALIGN and q(s + 8) < 1 << 20 and (s in rel or q(s) == 0))

    def starts(s):
        # A method can read as [drop, 0, size] across the next null-drop header.
        return header(s) and not (s in rel and header(s - 24) and header(s + 8))

    def slots(base):
        out = [base]
        s = base + 24
        while s in rel and rel[s] in fn and not starts(s):
            out.append(s)
            s += 8
        return out

    reg = json.loads((ROOT / "research/byte-windows.json").read_text())
    win = {}
    for p in ["research/byte-windows.json"] + reg["shards"]:
        for w in json.loads((ROOT / p).read_text()).get("windows", []):
            if w.get("target") == "node115":
                win[w["start"]] = w
    listed = Path(sys.argv[sys.argv.index("--list") + 1]) if "--list" in sys.argv else PACKET / "vtables.tsv"
    if "--seed" in sys.argv:
        found = set()
        inv_fns = {int(r["start_va"], 16) for r in csv.DictReader(INVENTORY.open(), delimiter="\t")
                   if r["set"] in ("B", "C")}
        for slot, t in rel.items():
            if not (ra <= slot < ra + rs):
                continue
            w = win.get(t)
            if (not w or w["component"] != COMPONENT or w.get("dependency")) and t not in inv_fns:
                continue
            if starts(slot):
                found.add(slot)
                continue
            s = slot
            while (s - 8) in rel and rel[s - 8] in fn and not starts(s - 8):
                s -= 8
            if starts(s - 24):
                found.add(s - 24)
        listed.write_text("vtable_va\tsize\talign\tslots\n" + "".join(
            "%s\t%d\t%d\t%d\n" % (hex(b), q(b + 8), q(b + 16), len([x for x in slots(b) if x in rel])) for b in sorted(found)))
    rows, bad = [], []
    for v in csv.DictReader(listed.open(), delimiter="\t"):
        b = int(v["vtable_va"], 16)
        if not starts(b) or (q(b + 8), q(b + 16)) != (int(v["size"]), int(v["align"])):
            bad.append(v["vtable_va"])
            continue
        ss = [x for x in slots(b) if x in rel]
        if len(ss) != int(v["slots"]):
            bad.append(v["vtable_va"])
        for x in ss:
            t = rel[x]
            w = win.get(t)
            o = owners.get(t, {})
            rows.append({"vtable_va": v["vtable_va"], "slot": "drop" if x == b else str((x - b) // 8 - 3),
                         "target": hex(t), "window_id": w["id"] if w else "",
                         "component": (w["component"] + ("/" + w["dependency"] if w.get("dependency") else "")) if w else "",
                         "owner_table": o.get("owner", "") if not w else ""})
    cols = ["vtable_va", "slot", "target", "window_id", "component", "owner_table"]
    with (out / "slots.tsv").open("w", newline="") as fh:
        wr = csv.DictWriter(fh, cols, delimiter="\t", lineterminator="\n")
        wr.writeheader()
        wr.writerows(rows)
    comp = {}
    for r in rows:
        k = r["component"] or "uncompared"
        comp[k] = comp.get(k, 0) + 1
    cov = set(win)
    vt_targets = {}
    for s, t in rel.items():
        if ra <= s < ra + rs:
            vt_targets[t] = vt_targets.get(t, 0) + 1
    inv = {int(r["start_va"], 16): r["set"] for r in csv.DictReader(INVENTORY.open(), delimiter="\t")}
    open_owned = sorted(hex(a) for a, st in inv.items() if st in ("B", "C") and a not in cov and vt_targets.get(a))
    fp = {a for a, w in win.items() if w["component"] == COMPONENT and not w.get("dependency")}
    in_slot = {int(r["target"], 16) for r in rows}
    fp_refd = {t for s, t in rel.items() if ra <= s < ra + rs and t in fp}
    summary = {"target_sha256": tro.SHA, "vtables": len(set(r["vtable_va"] for r in rows)) + 0,
               "vtables_listed_not_rederived": bad, "slots": len(rows),
               "slots_by_registered_component": dict(sorted(comp.items())),
               "uncompared_slot_targets": sorted(set(r["target"] for r in rows if not r["window_id"])),
               "inventory_functions_without_window_in_any_data_rel_ro_slot": open_owned,
               "of_those_outside_listed_vtables_inventory": sorted(f for f in open_owned if int(f, 16) not in in_slot),
               "data_rel_ro_slots_of_those": {f: sorted(hex(s) for s, t in rel.items()
                                                  if ra <= s < ra + rs and t == int(f, 16)) for f in open_owned},
               "first_party_node_runtime_windows_referenced_from_data_rel_ro": len(fp_refd),
               "of_those_outside_listed_vtables": sorted(hex(a) for a in fp_refd - in_slot)}
    (out / "summary.json").write_text(json.dumps(summary, indent=1) + "\n")
    print(json.dumps({k: (v if not isinstance(v, dict) else len(v)) for k, v in summary.items()}))


if __name__ == "__main__":
    main()

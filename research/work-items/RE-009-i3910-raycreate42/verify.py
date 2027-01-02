"""Linux #115 checkpoint visitors. Rebuild forecasts before revealing the fifteen bodies."""
import argparse
import csv
import json
from collections import Counter
from pathlib import Path
import struct
import subprocess
from forecast import (HERE, RAY, TARGET, SUBJECTS, cs, dump, family, models, need,
                      one, place, project, sha, stripped, u)
from byte_progress import compare
import quantity

PREFIX = "research/work-items/RE-009-i3910-raycreate42/"
BASE = "6c8e49ef0dc774a5656a14251c907e4bd627f446"
REGISTRY = "research/byte-windows/fp-abci.json"
REGISTRY_SHA = "db4e7dfef1131020156cfc05a3a28cf611f35e8495a7c18f814b1986655c8d38"
EXPOSED = {0x22a0fa0, 0x22a11e0, 0x22a1740}
PIN = {
    "compiler.json": "c6042adc820dbdde1b3aebdcb2e0a569ea50ccc5ae089cb49e2f793c70cfe89a",
    "forecast.json": "7145b52649f306fdd71d4ecd334043e4dc124e679b466a2f8a5cac1da311eaaa",
    "initial.bin": "dbeeb532bea00f083e186eeba200443bd2d7f70ba53673538c7e35e5623073b3",
    "placed.bin": "8864502c774e0ef03ad9aa8c17b90722830c0106fdef15af4eb72e909c469bb9",
    "quantity.json": "758826c3d62bbb88120f4b672c3966d457983308b3817674ab4467cda4d832e3",
    "previous.json": "4b3b76ffa298ca18669fda76a9168a127b8e9647fce45c2938646fe1d0557013",
}


def inputs(check_git):
    for name, pin in PIN.items():
        need(sha((HERE/name).read_bytes()) == pin, name)
    for row in (HERE/"INPUTS.sha256").read_text().splitlines():
        h, p = row.split("  ")
        need(sha(Path(p).read_bytes()) == h, p)
    # Drop all in-body terminal edges. Only descriptor roles from distinct callers are retained.
    def selected(name, fields, nested=False):
        with (RAY/name).open() as src:
            return [{k: row[k] for k in fields.split()} for row in csv.DictReader(src, delimiter="\t")
                    if not nested or row["table"].startswith("0x")]
    anchors = dict(top=selected("slots.tsv", "slot descriptor visit constructor"),
                   nested=selected("nested.tsv", "slot child table visit create visit_site create_site", True))
    need(dump(anchors) == (HERE/"anchors.json").read_bytes(), "caller selection")
    root = Path("research/work-items/RE-002-node115-elf-root-visitors")
    layouts = json.loads((root/"records.json").read_bytes())["models"]
    need(dump({str(i): layouts[i] for i in (6, 13)}) == (HERE/"layouts.json").read_bytes(),
         "supplemental layout models")
    prev = json.loads((HERE/"previous.json").read_bytes())
    if check_git:
        body = subprocess.check_output(["git", "show", BASE+":"+REGISTRY])
        need(sha(body) == REGISTRY_SHA and
             [r for r in json.loads(body)["windows"] if r["start"] in SUBJECTS] == prev,
             "registry prior")
        print("PASS original 15 registry records", BASE, REGISTRY_SHA)
    need(len(prev) == 15 and set(SUBJECTS) == {row["start"] for row in prev}, "prior selection")
    return {row["start"]: row for row in prev}


def rejection(raw, expected):
    need(raw == expected, "mutation baseline")
    for i in range(len(raw)):
        damaged = bytearray(raw)
        damaged[i] ^= 1
        need(damaged != expected, ("accepted bit flip", i))
    return len(raw)


def unwind(img, a, saved, controls, cies):
    ref = img.frame(a)
    frm = dict(saved)
    for key in ("cie", "cfa"):
        frm[key] = bytes.fromhex(frm[key])
    need(not u.differences(frm, ref) and frm["lsda"] is None and frm["personality"] is None,
         (hex(a), "frame"))
    fde, cie = ref["fde"], ref["cie_va"]
    cfa = frm["cfa"]
    # Use the observed .eh_frame slots for placement, without reading the CFA payload.
    record = struct.pack("<IIiI", len(cfa)+12, fde+4-cie, a-fde-8, frm["range"])+cfa
    controls["fde_byte_flips"] += rejection(record, img._record_bytes(fde))
    need(frm["cie"] == img._record_bytes(cie), "CIE")
    if cie not in cies:
        controls["cie_byte_flips"] += rejection(frm["cie"], img._record_bytes(cie))
        cies[cie] = frm["cie"].hex()
    return dict(fde=fde, cie=cie, raw=record.hex(), sha256=sha(record),
                range=frm["range"], lsda=None, personality=None, differences=[])


def check_candidates(model, raw, plan, stats):
    a = plan["start"]
    out = []
    for f, role in zip(model["fields"], plan["fields"], strict=True):
        k = f["offset"]
        need([f[t] for t in ("offset", "kind", "addend")] ==
             [role[t] for t in ("offset", "kind", "addend")], "field type")
        observed = a+k-f["addend"]+struct.unpack_from("<i", raw, k)[0]
        need(observed == role["address"], (hex(a), k, "placement"))
        stats["pilot_equal_fields"] += observed == role["pilot"]
        stats["equal_fields"] += 1
        stats["kind_"+str(f["kind"])] += 1
        out.append(dict(role, observed=observed, value=raw[k:k+4].hex(),
                        initial_equal=observed == role["pilot"]))
    return out


def other_choices(data, objs, target, rows):
    # All variants here are negative controls, evaluated after forecasting.
    d = {r["start"]: [f["address"] for f in r["fields"]] for r in data["records"]}
    rejected = []

    def reject(a, name, edits):
        model = objs[a]["model"]
        plan = d[a].copy()
        for j, v in edits.items():
            need(plan[j] != v, (name, "ineffective edit"))
            plan[j] = v
        body = place(model, a, plan)
        raw = target.body(a, len(body))
        result = compare(body, raw, [])
        legacy = compare(body, raw, model["fields"])
        need(not result["raw_equal"] and legacy["relocation_qualified"], name)
        rejected.append(dict(name=name, start=a, edits=edits, body_sha256=sha(body),
                             different=result["raw_difference_offsets"],
                             previous_relocation_qualified=legacy["relocation_qualified"]))

    q = data["quantity"]
    g = data["guard"]
    reject(0x22a11e0, "pilot pair", dict(enumerate(q["pilot"])))
    reject(0x22a11e0, "preceding table visitor", {1: rows["path"][0][-1]["fields"][2]})
    reject(0x22a11e0, "other stream", dict(enumerate(q["peer_children"])))
    alias = one([p for p in g["aliases"] if p != d[0x46f4560][3]], "nonzero alias")
    reject(0x46f4560, "nonzero alias", {3: alias})
    reject(0x46f4560, "equal word methods through different imports", dict(enumerate(g["other_qword"])))
    reject(0x22a0fa0, "qword GOT aliases", dict(enumerate(g["other_qword"])))
    for l, r in [(0x2739190, 0x2739240), (0x2739240, 0x2739190)]:
        reject(l, "equal-size nested option swap", {3: d[r][3]})
    for l, r in [(0x45147f0, 0x4514d70), (0x4514d70, 0x45147f0)]:
        reject(l, "8/8 payload table swap", {0: d[r][0]})
    reject(0x43086b0, "8/8 history metadata swap", {3:d[0x43086b0][4], 4:d[0x43086b0][3]})
    alt = one([p for p in data["packed_time"]["candidate_visits"] if p != d[0x15d1540][1]],
              "other packed time")
    reject(0x15d1540, "same packed-time tail", {1: alt})
    for x in (0x22a0fa0, 0x22a11e0, 0x22a1740, 0x22a1970, 0x22a1cc0, 0x15d1540):
        reject(x, "word 0/1 exchange",
               {j: d[x][j] ^ 0x459280 ^ 0x459348 for j,p in enumerate(d[x])
                if p in (0x459280, 0x459348)})
    return rejected


def compare_all(prev, projected):
    data = json.loads(projected["forecast.json"])
    q = json.loads(projected["quantity.json"])
    need(q["selected"] == data["quantity"]["selected"], "independent receiver")
    img, objs = u.load_target(), models()
    stats, controls, records, cies, differences = Counter(), Counter(), [], {}, []
    for r in data["records"]:
        a, n, i = r["start"], r["length"], r["candidate_offset"]
        obj, old = objs[a], prev[a]
        m = obj["model"]
        src = old["source"]
        prior_body = Path(src["path"]).read_bytes()[src["offset"]:src["offset"]+src["length"]]
        rel = old["relocations"]
        need(rel["pointer"] == ["models", abs(SUBJECTS[a]), "fields"] and
             json.loads(Path(rel["path"]).read_bytes())["models"][abs(SUBJECTS[a])] == m and
             family(SUBJECTS[a]) in rel["path"], "compiler model")
        need(prior_body == bytes.fromhex(m["body"]) and sha(prior_body) == src["body_sha256"],
             "compiler prior")
        target = img.body(a,n)
        need(old["start"] == a and old["end"] == a+n == img.fdes[a]["end"] and
             old["component"] == "abci" and old["target"] == "node115"
             and sha(target) == old["target_body_sha256"], "identity and extent")
        pilot = projected["initial.bin"][i:i+n]
        final = projected["placed.bin"][i:i+n]
        need(sha(pilot) == r["first_sha256"] and sha(final) == r["final_sha256"], "forecast hashes")
        prior = compare(prior_body, target, m["fields"])
        first, last = compare(pilot, target, []), compare(final, target, [])
        need(prior["relocation_qualified"] and last["raw_equal"] and last["relocation_bytes"] == 0,
             "comparison")
        fields = check_candidates(m, target, r, stats)
        if not first["raw_equal"]:
            differences.append(dict(start=a, initial=pilot.hex(), target=target.hex(),
                                    changed_offsets=first["raw_difference_offsets"],
                                    fields=[f for f in fields if not f["initial_equal"]]))
        frame = unwind(img, a, obj["frame"], controls, cies)
        controls["text_byte_flips"] += rejection(final, target)
        for f in fields:
            for bit in range(32):
                damaged = bytearray(final)
                damaged[f["offset"]+bit//8] ^= (1 << (bit%8))
                need(not compare(damaged, target, [])["raw_equal"], "accepted corrupt operand")
                controls["operand_bit_flips"] += 1
        stats.update(bytes=n, rows=1, prior_equal=prior["raw_equal_bytes"],
                     prior_masks=prior["relocation_bytes"], pilot_equal=first["raw_equal_bytes"],
                     pilot_exact=first["raw_equal"], final_equal=last["raw_equal_bytes"],
                     final_exact=last["raw_equal"], remaining_masks=last["relocation_bytes"],
                     fde_bytes=len(bytes.fromhex(frame["raw"])), caller_records=sum(
                         p["start"] == a for p in data["callers"]))
        records.append(dict(start=a, end=a+n, length=n, id=old["id"], family=family(SUBJECTS[a]),
                            index=abs(SUBJECTS[a]), source_offset=i, source_body_sha256=sha(final),
                            target_body_sha256=sha(target), same_address_prior_seen=a in EXPOSED,
                            prior=prior, pilot=first, final=last, fields=fields, unwind=frame))
    need([(r["start"], r["changed_offsets"]) for r in differences] ==
         [(0x22a11e0, [84, 85, 86, 112, 113, 114])], "pilot dissent")
    need(stats["equal_fields"] == 92 and stats["pilot_equal_fields"] == 90 and
         stats["final_equal"] == 2958 and stats["pilot_equal"] == 2952 and stats["rows"] == 15,
         "population")
    # Post-placement verification of fixed bytes only. No credit for either body's operands.
    checks = []
    for v in (q["path"][0][-1]["fields"][2], q["selected"][1]):
        layout = q["geometry"]
        need(img.fdes[v]["end"] == v+101 and
             stripped(img.body(v,101), layout["fields"]) == bytes.fromhex(layout["body"]),
             "two-child fixed bytes")
        checks.append(dict(start=v, length=101, layout=6, fixed=89, excluded=[[k, 4] for k in (15,36,92)]))
    rejected = other_choices(data, objs, img, q)
    controls.update(wrong_placements=len(rejected), ordered_withheld=len(data["ordered_descriptors"]["controls"]),
                    matched_import_peers=len(data["peer_controls"]))
    print("PASS all measured text, placements and frames", dict(stats))
    print("PILOT dissent", [(hex(x["start"]), x["changed_offsets"]) for x in differences])
    print("PASS negative and peer checks", dict(controls))
    result = dict(target_sha256=TARGET, registry_base=BASE, registry_sha256=REGISTRY_SHA, pins=PIN,
                  totals=stats, records=records, cie=cies, pilot_dissent=differences,
                  supplementary_fixed_only=checks)
    return {"comparison.json": dump(result), "controls.json":dump(dict(totals=controls, rejected=rejected))}


def propose(path, prev, exported, omit):
    out = []
    for r in json.loads(exported["comparison.json"])["records"]:
        a = r["start"]
        if a in omit:
            continue
        old = prev[a]
        src = dict(path=PREFIX+"placed.bin", encoding="binary", length=r["length"],
                   offset=r["source_offset"], body_sha256=r["source_body_sha256"])
        kind = ("Rust 1.95.0 layout model, disjoint placement after two pilot misses" if a == 0x22a11e0
                else "Rust 1.95.0 layout model, disjoint peer and descriptor placement")
        row = dict(old, source=src, prior_candidate=old, evidence=PREFIX+"comparison.json",
                   source_kind=kind, boundary_basis="Full Linux #115 FDE, Rust STT_FUNC, compiler CFI "
                   "and RELRO receiver pair. All fifteen bodies withheld for placement.")
        del row["relocations"]
        out.append(row)
    pins = {PREFIX+n: sha(blob) for n, blob in exported.items()}
    for name in ["compiler.json", "previous.json", "anchors.json", "layouts.json", "INPUTS.sha256"]:
        pins[PREFIX+name] = sha((HERE/name).read_bytes())
    body = dump(dict(windows=out, data_windows=[], evidence_sha256=pins))
    path.write_bytes(body)
    print("PASS proposal", len(out), "windows", sum(r["end"]-r["start"] for r in out), "bytes", sha(body))


def main():
    ap = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    ap.add_argument("--export", type=Path)
    ap.add_argument("--propose", type=Path)
    ap.add_argument("--pilot-only", type=Path)
    ap.add_argument("--unexposed", type=Path)
    ap.add_argument("--history", action="store_true", help="also read the prior commit using git show")
    args = ap.parse_args()
    print("Capstone", cs.__version__, "Linux #115", TARGET)
    for fill in (0, 0xcc):
        fs = project(fill)
        fs["quantity.json"] = quantity.find(fill)
        for name, content in fs.items():
            need(sha(content) == PIN[name], name)
        if fill == 0:
            first = fs
        else:
            need(fs == first, "contaminated projection")
        print(f"PASS {fill:#04x} withholding 15 then 271 FDEs, pinned forecasts")
    prev = inputs(args.history)
    comparisons = compare_all(prev, fs)
    if args.export:
        args.export.mkdir(parents=True, exist_ok=True)
    for n, body in comparisons.items():
        if args.export:
            (args.export/n).write_bytes(body)
        else:
            need((HERE/n).read_bytes() == body, n)
        print("EXPORT" if args.export else "PASS", n, sha(body))
    for path, omit in [(args.propose, set()), (args.pilot_only, {0x22a11e0}), (args.unexposed, EXPOSED)]:
        if path:
            propose(path, prev, {**fs, **comparisons}, omit)


if __name__ == "__main__":
    main()


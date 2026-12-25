"""Recheck DEX #3920 unwind evidence against the pinned Linux x86-64 node."""
import argparse
from collections import Counter
import copy
import csv
import json
from pathlib import Path
import struct

from extract import HERE, ROOT, LINKED, extract, lookup, require, sha, source_body, targets, uw
import byte_progress as bp

WI = ROOT / "research/work-items"
BULK = ("RE-002-node115-unwind-comparison", "RE-002-i11364-build-variants",
        "RE-002-i11364-unwind-sweep-w1")
WAVE = "RE-007-node115-dex-registry-cgu-unwind-identity"
FIELD = "RE-001-i11364-w37-dex-field-unwind"
PAIR = "RE-007-node115-i3920-pair-b"
SUPPLEMENTARY = {
    0x1c31270: "main12-low", 0x1e14ba0: "main8", 0x23e6390: "book",
    0x2d55d30: "central", 0x3c48b40: "deploy", 0x40d4800: "median-stream",
    0x45294a0: "reserve-2-v0", 0x4ae7bd0: "main12-high",
}
PERSONALITY = 0x64efa28
RUST = 0x5cad7b0
READERS = {"zR": 0xca6ed8, "zPLR": 0x103d604}


def rows(file):
    with file.open() as stream:
        yield from csv.DictReader(stream, delimiter="\t")


def frame_hash(t):
    return sha(repr([t[f] for f in uw.FIELDS]).encode())


def section_data(image, name, va, size):
    at = image._offset(name, va)
    sec = image.secs[name]
    require(at+size <= sec["offset"]+sec["size"], f"truncated {name}")
    return image.data[at:at+size]


def index(image):
    sec = image.secs[".eh_frame_hdr"]
    base = sec["address"]
    raw = section_data(image, ".eh_frame_hdr", base, sec["size"])
    require(raw[:4] == bytes.fromhex("011b033b"), "header encoding")
    eh, n = struct.unpack_from("<iI", raw, 4)
    require(base+4+eh == image.secs[".eh_frame"]["address"], "header frame pointer")
    require(n == len(image.fdes) == 135313 and len(raw) == 12+8*n, "header count")
    idx = {}
    previous = -1
    for i, (pc, ptr) in enumerate(struct.iter_unpack("<ii", raw[12:])):
        start, addr = base+pc, base+ptr
        require(previous < start and image.fdes[start]["fde"] == addr, "header look-up")
        idx[start] = base+12+8*i
        previous = start
    sec = image.secs[".rela.dyn"]
    rel = section_data(image, ".rela.dyn", sec["address"], sec["size"])
    entries = [r for r in struct.iter_unpack("<QQq", rel) if r[0] == PERSONALITY]
    require(entries == [(PERSONALITY, 8, RUST)] and image.slots[PERSONALITY] == "rust_eh_personality",
            "personality slot binding")
    return idx


def snapshot(image, check_registry):
    data = {}
    for row in rows(HERE/"scope.tsv"):
        start = int(row["start"], 16)
        size = int(row["end"], 16)-start
        require(start not in data and image.frame(start)["range"] == size, "non-unique/incomplete FDE")
        require(sha(image.body(start, size)) == row["target_body_sha256"], "target body hash")
        data[start] = row
    require(len(data) == 579 and sum(image.frame(s)["range"] for s in data) == 689580,
            "baseline DEX first-party scope")
    if check_registry:
        live = bp.load_registry(uw.ROOT)["windows"]
        current = {w["start"]: w for w in live if w["target"] == "node115"}
        for start, row in data.items():
            w = current.get(start, {})
            require(w.get("end") == int(row["end"], 16) and
                    w.get("target_body_sha256") == row["target_body_sha256"],
                    f"registry extent or hash at {start:#x}")
    return data


def existing(image, scope):
    """Count each historical result once. Rebind the compared fields to the live image."""
    prior = {}
    for packet in BULK:
        for r in rows(WI/packet/"results.tsv"):
            start = int(r["start"], 16)
            if start in scope and r["result"] == "equal":
                require(r["record"] == frame_hash(image.frame(start))[:16], f"{packet} {start:#x}")
                prior.setdefault(start, packet)
    for packet, file in ((FIELD, "measurements.json"), (WAVE, "records.json")):
        for r in json.loads((WI/packet/file).read_text())["rows"]:
            start = int(r["start"], 16)
            if start not in scope or start in prior:
                continue
            t = image.frame(start)
            require(scope[start]["target_body_sha256"] == r["target_body_sha256"], "prior body hash")
            if packet == FIELD:
                require(image._record_bytes(t["fde"]).hex() == r["target_fde_raw"] and
                        t["cie"].hex() == r["target_cie"] == r["compiled_cie"] and
                        t["cfa"][1:].hex() == r["target_program"] == r["compiled_program"] and
                        t["lsda"] == r["target_lsda"] == r["compiled_lsda"] and
                        bytes.fromhex(r["compiled_fde_raw"])[12:] == image._record_bytes(t["fde"])[12:], f"field evidence {start:#x}")
            else:
                # A negative action filter in this Rust build references a terminating
                # zero beyond the type base. The earlier reader ended at that base.
                # Retain those exact captures as historical input only.
                if t["lsda"] and r["lsda"] + "00" == t["lsda"].hex():
                    continue
                require(t["cie"].hex() == r["cie"] and r["fde_range"] == t["range"] and
                        t["fde"] == int(r["fde_va"], 16) and
                        (t["lsda"] and t["lsda"].hex()) == r["lsda"], f"wave evidence {start:#x}")
                require(t["cfa"][1+t["cfa"][0]:].hex() == r["program"], f"wave CFI {start:#x}")
            prior.setdefault(start, packet)
    blocks = json.loads((WI/PAIR/"records.json").read_text())["blocks"]
    for key, block in blocks.items():
        data = bytes.fromhex(block["placed_hex"])
        raw = section_data(image, block["section"], int(block["va"], 16), len(data))
        require(data == raw and raw.hex() == block["target_hex"], f"pair-b {key}")
    for start in (0x55f5af0, 0x55f5cc0):
        t = image.frame(start)
        require(image._record_bytes(t["fde"]).hex() == blocks[f"fde_{start:x}"]["placed_hex"] and
                blocks[f"lsda_{start:x}"]["placed_hex"].startswith(t["lsda"].hex()), "pair-b records")
        prior.setdefault(start, PAIR)
    return prior


def fields(x):
    out = []
    for i, k, a in x["rels"]:
        require(k in (2, 4, 9, 22), "code relocation kind")
        item = {"offset": i, "width": 4, "kind": k, "addend": a}
        if k == 22:
            item["relaxation"] = "gottpoff-ie-le"
        out.append(item)
    return out


def changes(one, two):
    require(len(one) == len(two), "record size")
    return [i for i, (a, b) in enumerate(zip(one, two)) if a != b]


def checked_header(raw, base, start, fde):
    require(raw == struct.pack("<ii", start-base, fde-base), "header search entry")


def placed(image, start, x, t):
    """Resolve precisely the compiler's PC32 fields and the FDE-to-CIE distance."""
    cie, fde = bytearray.fromhex(x["cie"]), bytearray.fromhex(x["fde"])
    for r in (cie, fde):
        require(len(r) >= 16 and struct.unpack_from("<I", r)[0] == len(r)-4, "record length")
    pos, cp = x["fde_at"], x["cie_at"]
    require(0 <= cp < cp+len(cie) <= pos and pos+len(fde) <= x["frame_size"], "object frame extents")
    require(struct.unpack_from("<I", fde, 4)[0] == pos+4-cp, "CIE back-reference")
    require(struct.unpack_from("<II", fde, 8) == (0, t["range"]), "object initial location/range")
    require(x["section"] > 0 and x["file_offset"] >= x["function_at"] >= 0 and
            x["aliases"] and x["frame_offset"] > 0, "object function")
    require(len(bytes.fromhex(x["object_sha256"])) == 32, "object digest")
    # The extraction step follows each referenced ELF symbol to its section.
    # Here, verify the field positions, types, addends and empty storage.
    def offsets(rel):
        require(all(sym > 0 for _, _, sym, _ in rel), "ELF symbol index")
        return [(i, k, a) for i, k, _, a in rel]
    cr, fr = offsets(x["cie_rels"]), offsets(x["frame_rels"])
    cv, fv = t["cie_va"], t["fde"]
    table = None
    if x["lsda"] is not None:
        require(cv == READERS["zPLR"] and t["lsda_va"] is not None, "exception CIE")
        require(cr == [(19, 2, 0)] and fr == [(8, 2, 0), (17, 2, 0)], "zPLR relocations")
        require(x["personality"] == ["DW.ref.rust_eh_personality", 1, "rust_eh_personality", 0] and
                t["personality"] == "rust_eh_personality", "DW.ref personality")
        require(cie[19:23] == bytes(4) and fde[16:21] == b"\x04"+bytes(4), "PC32 storage")
        sh, at, data, used = x["lsda"]
        raw = bytes.fromhex(data)
        require(sh > 0 and at > 0 and 0 < used <= len(raw) < used+4 and not any(raw[used:]),
                "LSDA storage and alignment")
        def no_fixup(_, value):
            require(value == 0, "non-null type entry")
        parsed = uw.parse_lsda(raw, 0, len(raw), no_fixup)
        table = raw[:used]
        require(table == parsed["raw"] == t["lsda"], "LSDA bytes")
        require(all(parsed[k] == t[k] for k in ("types", "sites", "filters")), "exception actions")
        # Compare even the zero-filled alignment up to the end of this emitted
        # .gcc_except_table.* section, separately from the logical table.
        require(raw == section_data(image, ".gcc_except_table", t["lsda_va"], len(raw)),
                "raw LSDA section bytes")
        struct.pack_into("<i", cie, 19, PERSONALITY-cv-19)
        struct.pack_into("<i", fde, 17, t["lsda_va"]-fv-17)
    else:
        require(cv == READERS["zR"] and t["lsda_va"] is None and x["personality"] is None,
                "plain CIE")
        require(not cr and fr == [(8, 2, 0)] and fde[16] == 0, "zR relocations")
    struct.pack_into("<Ii", fde, 4, fv+4-cv, start-fv-8)
    require(cie == image._record_bytes(cv), "placed CIE")
    require(fde == image._record_bytes(fv), "placed FDE")
    tail = bytes(fde[16:])
    end = uw.program_end(tail)
    return bytes(cie), bytes(fde), len(tail)-1-tail[0], len(tail)-end


def check_cancel(x, ref, start, t):
    destinations = {0x2c472c0: 0x2bf9910, 0x55ac2e0: 0x54dcfe0, 0x55ac680: 0x54dd4f0}
    require(x.get("canceller", "").endswith("7ucancel18cancel_user_orders") and
            [590, 4, -4] in x["rels"] and ref[589] == 0xe8, "canceller reference")
    require(start+594+struct.unpack_from("<i", ref, 590)[0] == destinations[start],
            "canceller direct destination")
    require((528, 66, 866, 0) in t["sites"] and (594, 191, 0, 0) in t["sites"],
            "canceller call-site coverage")


def compare(image, idx, start, src, x):
    t = image.frame(start)
    body = source_body(start, src)
    require(t["range"] == len(body) and sha(body) == x["body_sha256"], "compiled text identity")
    if start in LINKED:
        require(x["rels"] == LINKED[start], "linked reference RELA")
    ref = image.body(start, len(body))
    if start in (0x2c472c0, 0x55ac2e0, 0x55ac680):
        check_cancel(x, ref, start, t)
    rec = bp.compare(body, ref, fields(x))
    require(rec["relocation_qualified"], "non-relocation difference")
    require(all(body[i:i+4] == bytes(4) for i, _, _ in x["rels"]), "code RELA storage")
    cie, fde, cfi, nops = placed(image, start, x, t)
    row = section_data(image, ".eh_frame_hdr", idx[start], 8)
    checked_header(row, image.secs[".eh_frame_hdr"]["address"], start, t["fde"])
    return dict(start=hex(start), size=len(body), target_body_sha256=sha(ref), text=rec,
                header_va=hex(idx[start]), header=row.hex(), cie_va=hex(t["cie_va"]),
                cie=cie.hex(), cie_raw_differences=changes(cie, bytes.fromhex(x["cie"])),
                fde_va=hex(t["fde"]), fde=fde.hex(), fde_raw_differences=changes(fde, bytes.fromhex(x["fde"])),
                cfi_bytes=cfi, terminal_nops=nops, lsda_va=t["lsda_va"] and hex(t["lsda_va"]),
                lsda_bytes=len(t["lsda"] or b""), sites=len(t["sites"] or ()),
                action_filters=t["filters"] or {}, frame_sha256=frame_hash(t))


def stable(row):
    """The measured text/RELA and entire placed records remain mandatory across builds.

    The file hash, symbol table indices and section offsets can change with the
    path and compile order. None are used as an identity test across rebuilds.
    """
    r = dict(row)
    r.pop("fde_raw_differences")  # the object-internal prior CIE offset can vary
    return r


def encoded(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True)


def check_alternates(image, data):
    """Same text and RELA, different unwind. Retain the original failed observations."""
    counts = Counter()
    seen = set()
    for line in (HERE/"negative.jsonl").read_text().splitlines():
        record = json.loads(line)
        start, x, kind = int(record["start"], 16), record["emitted"], record["reason"]
        require(start not in seen, "duplicate alternate")
        seen.add(start)
        good = data[start][1]
        require(all(x[key] == good[key] for key in ("body_sha256", "rels", "cie", "personality")),
                "alternate body, relocation, CIE or personality")
        t = image.frame(start)
        bad_fde, good_fde = bytes.fromhex(x["fde"]), bytes.fromhex(good["fde"])
        if kind == "terminal padding":
            require(x["fde_at"]+len(bad_fde) == x["frame_size"] and
                    bad_fde[8:] == good_fde[8:]+bytes(4), "terminal DW_CFA_nop difference")
            require((x["lsda"] and x["lsda"][2:]) == (good["lsda"] and good["lsda"][2:]),
                    "terminal alternate LSDA")
            why = "placed FDE"
        else:
            require(kind == "call-site ranges" and bad_fde[8:] == good_fde[8:], "alternate call FDE")
            table = bytes.fromhex(x["lsda"][2])
            sites = uw.parse_lsda(table, 0, len(table), lambda *_: None)["sites"]
            expected = list(t["sites"])
            require(expected[3:5] == [(528, 66, 866, 0), (594, 191, 0, 0)], "target call spans")
            expected[3:5] = [(528, 11, 866, 0), (539, 246, 0, 0)]
            require(sites == expected and changes(table, bytes.fromhex(good["lsda"][2])) == [24, 28, 30],
                    "alternate call spans")
            why = "LSDA bytes"
        try:
            placed(image, start, x, t)
        except ValueError as exc:
            require(str(exc) == why, f"unexpected alternate failure {start:#x}")
            counts[kind] += 1
        else:
            raise ValueError(f"accepted divergent unwind {start:#x}")
    require(counts == {"terminal padding": 13, "call-site ranges": 3}, "alternate scope")
    print("text-matched alternate records rejected", encoded(counts))


def control_checks(image, idx, data, measured):
    counts = Counter()

    def refuses(label, function, *args):
        try:
            function(*args)
        except (ValueError, struct.error):
            counts[label] += 1
        else:
            raise ValueError("accepted corruption: " + label)

    def flip(blob, i):
        raw = bytearray.fromhex(blob)
        raw[i] ^= 1
        return raw.hex()

    for start, (source, x) in data.items():
        args = (image, idx, start, source)
        row = measured[start]
        for key, offset, name in (("cie", -1, "CIE"),
                                  ("fde", 0, "record-length"),
                                  ("fde", 4, "CIE-link"),
                                  ("fde", 8, "initial-location"),
                                  ("fde", 12, "range"),
                                  ("fde", 21 if x["lsda"] else 17, "CFI"),
                                  ("fde", -1, "final-byte")):
            refuses(name, compare, *args, {**x, key: flip(x[key], offset)})
        refuses("source-hash", compare, *args, {**x, "body_sha256": "0"*64})
        refuses("PC32", compare, *args, {**x, "frame_rels": x["frame_rels"][1:]})
        refuses("header", checked_header, bytes.fromhex(flip(row["header"], 4)),
                image.secs[".eh_frame_hdr"]["address"], start, image.frame(start)["fde"])
        if "canceller" in x:
            refuses("canceller-binding", compare, *args, {**x, "canceller": "sweep"})
            ref = image.body(start, row["size"])
            wrong = ref[:590]+bytes(4)+ref[594:]
            refuses("canceller-target", check_cancel, x, wrong, start, image.frame(start))
        if x["rels"]:
            refuses("missing-text-RELA", compare, *args, {**x, "rels": []})
        if x["lsda"]:
            altered = copy.deepcopy(x)
            altered["lsda"][2] = flip(x["lsda"][2], 0)
            refuses("LSDA", compare, *args, altered)
            refuses("LSDA-PC32", compare, *args, {**x, "frame_rels": x["frame_rels"][:1]})
            refuses("personality", compare, *args, {**x, "personality": None})
            refuses("personality-PC32", compare, *args, {**x, "cie_rels": []})
            if x["lsda"][3]*2 < len(x["lsda"][2]):
                altered = copy.deepcopy(x)
                altered["lsda"][2] = flip(x["lsda"][2], -1)
                refuses("LSDA-alignment", compare, *args, altered)
    print("corruption controls rejected", sum(counts.values()), encoded(counts))


def read_captures(wanted):
    bindings = {}
    plans = json.loads((HERE/"builds.json").read_text())
    for line in (HERE/"objects.jsonl").read_text().splitlines():
        record = json.loads(line)
        x = record["emitted"]
        require(x["build"] in plans and len(record["starts"]) > 0, "unknown or empty object profile")
        for a in record["starts"]:
            start = int(a, 16)
            require(start not in bindings and start in wanted, "duplicate or unknown binding")
            if start in SUPPLEMENTARY:
                require(x["build"] == SUPPLEMENTARY[start], f"supplemental profile {start:#x}")
            bindings[start] = wanted[start], x
    require(bindings.keys() == wanted.keys(), "incomplete object coverage")
    return bindings


def rebuild(out, requested, image, idx, data, measured):
    recipes = {x["build"] for _, x in data.values()}
    chosen = set(requested) if requested else recipes
    require(chosen <= recipes, "unknown or prerequisite-only build")
    needed = {s: src for s, (src, x) in data.items() if x["build"] in chosen}
    by_key = {}
    for start, source in needed.items():
        x = data[start][1]
        by_key.setdefault((x["build"], lookup(start, source)), []).append(start)
    matched = set()
    for obj in extract(out, sorted(chosen), needed):
        for s in by_key.get((obj["build"], obj["body_sha256"]), ()):
            if s in matched or obj["rels"] != data[s][1]["rels"]:
                continue
            try:
                actual = compare(image, idx, s, needed[s], obj)
            except ValueError:
                continue
            if stable(actual) == stable(measured[s]):
                matched.add(s)
    missing = sorted(set(needed)-matched)
    require(not missing, "objects did not reproduce: "+", ".join(map(hex, missing)))
    print("object replay passed", encoded({"functions": len(matched), "profiles": len(chosen)}))


def summarize(image, prior, data, measured):
    selected = [r for s, r in measured.items() if s not in SUPPLEMENTARY]
    old = Counter(prior.values())
    item = {s: x for s, (_, x) in data.items() if s not in SUPPLEMENTARY}
    return {
        "target": uw.SHA256,
        "baseline_commit": "40f329ca2ad8ed0e4ccdc754648acb81fec17af8",
        "registered": len(prior)+len(selected),
        "registered_code_bytes": sum(image.frame(s)["range"] for s in prior.keys() | item.keys()),
        "prior_unique": old,
        "prior_code_bytes": sum(image.frame(s)["range"] for s in prior),
        "newly_compared": len(selected),
        "registered_fresh_totals": {
            "zR": sum(x["lsda"] is None for x in item.values()),
            "zPLR": sum(x["lsda"] is not None for x in item.values()),
            "text_bytes": sum(r["size"] for r in selected),
            "raw_equal_text_bytes": sum(r["text"]["raw_equal_bytes"] for r in selected),
            "non_relocation_text_bytes": sum(r["text"]["non_relocation_bytes"] for r in selected),
            "different_non_relocation_text_bytes":
                sum(len(r["text"]["non_relocation_difference_offsets"]) for r in selected),
            "text_relocations": sum(len(x["rels"]) for x in item.values()),
            "fde_bytes": sum(len(r["fde"])//2 for r in selected),
            "cfi_bytes_including_nops": sum(r["cfi_bytes"] for r in selected),
            "lsda_bytes": sum(r["lsda_bytes"] for r in selected),
            "lsda_emitted_including_alignment": sum(len(x["lsda"][2])//2 for x in item.values() if x["lsda"]),
            "call_sites": sum(r["sites"] for r in selected),
            "header_bytes": 8*len(selected),
            "distinct_cie_bytes": sum(len(bytes.fromhex(c)) for c in {r["cie"] for r in selected}),
            "different_placed_unwind_bytes": 0,
        },
        "supplementary": {hex(s): {"build": name,
                                   "text_bytes": measured[s]["size"],
                                   "fde_bytes": len(measured[s]["fde"])//2,
                                   "lsda_bytes": measured[s]["lsda_bytes"]}
                          for s, name in SUPPLEMENTARY.items()},
        "all_fresh_builds": len({x["build"] for _, x in data.values()}),
        "all_fresh_objects": len({x["object_sha256"] for _, x in data.values()}),
        "all_fresh_unique_functions": len({(x["object_sha256"], x["section"], x["function_at"])
                                           for _, x in data.values()}),
    }


def artifacts(image, prior, data, measured):
    summary = summarize(image, prior, data, measured)
    reports = {
        "measurements.jsonl": "".join(encoded(measured[s])+"\n" for s in sorted(measured)),
        "prior.tsv": "start\tpacket\tframe_sha256\n"+"".join(
            f"{s:x}\t{prior[s]}\t{frame_hash(image.frame(s))}\n" for s in sorted(prior)),
        "summary.json": json.dumps(summary, indent=2, sort_keys=True)+"\n",
    }
    return summary, reports


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--registry", action="store_true", help="also require the pinned extents in the local registry")
    parser.add_argument("--objects", type=Path, help="inspect rebuilt Linux object directories")
    parser.add_argument("recipes", nargs="*", help="restrict --objects to the specified recipes")
    args = parser.parse_args()
    if args.recipes and not args.objects:
        parser.error("recipe filters require --objects")
    image = uw.load_target()
    idx = index(image)
    scope = snapshot(image, args.registry)
    prior = existing(image, scope)
    wanted = targets()
    require(set(wanted) == (scope.keys()-prior.keys()) | SUPPLEMENTARY.keys(), "coverage partition")
    data = read_captures(wanted)
    measured = {s: compare(image, idx, s, src, x) for s, (src, x) in data.items()}
    summary, reports = artifacts(image, prior, data, measured)
    for file, expected in reports.items():
        require(expected.encode() == (HERE/file).read_bytes(), file+" drift")
    print("Linux x86-64 node #115", uw.SHA256)
    print(len(idx), "FDE/header pairs verified,", len(prior), "prior DEX results rebound")
    print(summary["newly_compared"], "registered exact placed CIE/FDE/LSDA comparisons",
          "plus", len(SUPPLEMENTARY), "supplementary")
    print(summary["registered"], "registered windows accounted for,", summary["registered_code_bytes"], "code bytes")
    check_alternates(image, data)
    if args.self_test:
        control_checks(image, idx, data, measured)
    if args.objects:
        rebuild(args.objects, args.recipes, image, idx, data, measured)


if __name__ == "__main__":
    main()

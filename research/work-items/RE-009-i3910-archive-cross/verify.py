#!/usr/bin/env python3
"""Check a frozen linked store comparison or a fresh object build. No ELF execution."""
import argparse
from copy import deepcopy
import json
from pathlib import Path
import re
import sys

sys.dont_write_bytecode = True
from bindings import PC, check_roots, place
from compare_build import BLOCK_SHA, RETAINED, SHA, data, graph, run_case
from extract import Archive, HERE, private, require

CASES = dict(line.split(maxsplit=1) for line in (HERE / "cases.txt").read_text().splitlines())
EXPECTED = {
    "linked": set(), "link_result": {"height", "block"},
    "link_key": {"key", "submit"}, "link_label": set(), "link_threshold": {"tracker"},
    "anchor": set(), "compact": {"submit", "block", "height", "place", "inner_drop", "outer_drop", "json"},
    "neg_result": {"height", "block"}, "neg_key": {"key"}, "neg_label": set(),
    "neg_saturating": {"height", "place", "block"}, "neg_vec": {"height", "place", "block"},
    "ctl_endian": {"tracker"}, "ctl_threshold": {"tracker"}, "ctl_wrap": {"tracker"},
}
BODY_SIZES = {
    "linked": ("block",1355), "link_result": ("block",1332), "link_key": ("key",241),
    "link_label": ("encode",533), "link_threshold": ("tracker",1623),
    "anchor": ("block",1355), "compact": ("block",1350), "neg_result": ("block",1332),
    "neg_key": ("key",241), "neg_label": ("encode",533), "ctl_endian": ("tracker",1606),
    "ctl_wrap": ("tracker",1668), "ctl_threshold": ("tracker",1623),
    "neg_saturating": ("block",1340), "neg_vec": ("block",1365),
}


def dumps(x):
    return json.dumps(x, sort_keys=True, indent=2) + "\n"


def pack(cases):
    # Deduplication applies only to storage. Equal code can have different
    # relocations, different linked data, or two distinct local symbol definitions.
    code = bytearray()
    offsets = {}
    docs, use, index = {}, {}, {}
    for name, case in cases.items():
        use[name] = {}
        for label, raw in case.items():
            obj = dict(raw)
            body = bytes.fromhex(obj.pop("code"))
            if body not in offsets:
                offsets[body] = len(code)
                code.extend(body)
            obj["body_offset"] = offsets[body]
            key = dumps(obj)
            if key not in index:
                ident = f"{name}/{label}"
                docs[ident], index[key] = obj, ident
            use[name][label] = index[key]
    return bytes(code), dict(target=SHA, options=CASES, selections=use, objects=docs)


def unpack(folder):
    doc = json.loads((folder / "records.json").read_text())
    code = (folder / "bodies.bin").read_bytes()
    require(doc["target"] == SHA and doc["options"] == CASES, "snapshot options")
    require(set(doc["selections"]) == set(CASES), "case names")
    out = {}
    for name in CASES:
        out[name] = {}
        for label, ref in doc["selections"][name].items():
            row = dict(doc["objects"][ref])
            off = row.pop("body_offset")
            require(0 <= off < off + row["size"] <= len(code), "body bounds")
            row["code"] = code[off:off+row["size"]].hex()
            out[name][label] = row
    return out


def report(cases, image, verbose):
    docs, lines = {}, []
    baseline = cases["linked"]
    require({k for k in baseline if baseline[k]["code"] != cases["anchor"][k]["code"]}
            == {"submit","line","height_line","place_line"}, "32-to-24-unit control")
    require(len({baseline[k]["code"] for k in ("journal","height_journal","place_journal")}) == 1,
            "identical unplaced journal text")
    require(len({baseline[k]["symbols"][0] for k in ("journal","height_journal","place_journal")}) == 3,
            "distinct journal types")
    require(baseline["block"]["body_sha256"] == BLOCK_SHA, "sibling unplaced store")
    require(baseline["encode"]["body_sha256"] ==
            "ea39db2b804242f35657da7686e047a0f01489697fecd23de6fa332b4323378e", "serializer identity")
    cols = "compiler native compiler_ins native_ins rela equal_raw outside denominator unwind first_difference".split()
    lines.append("\t".join(["case", "role", "start", *cols, "text_after_placement", "compiler_sha256"]))
    for name in CASES:
        rows = cases[name]
        doc = run_case(image, name, rows)
        source = "linked" if name.startswith("link") else "anchor"
        changed = {k for k in rows if rows[k]["code"] != cases[source][k]["code"]}
        require(changed == EXPECTED[name], f"{name}: different set of changed sections {changed}")
        role, size = BODY_SIZES[name]
        require(rows[role]["size"] == size, f"{name}: control size")
        if name in ("linked", "anchor", "compact"):
            want = {"linked": RETAINED | {"submit"}, "anchor": RETAINED,
                    "compact": (RETAINED-{"block"}) | {"submit"}}[name]
            require(set(doc["placement"]) == want, f"{name}: text placements")
            for k in want:
                require(doc["comparison"][k]["unwind"] in ("equal", "padding"), f"{k}: frame")
            require(rows["inner_drop"]["file"] != rows["outer_drop"]["file"], "drop definitions")
            docs[name] = doc
        if name in ("neg_label","link_label"):
            require(bytes.fromhex(rows["encode"]["data"]["196"]) == b"receiptz", "literal control")
        for label in PC:
            r = doc["comparison"][label]
            status = "equal" if label in doc["placement"] else "unplaced"
            words = [name, label, r["start"], *[str(r[k]) for k in cols],
                     status, r["compiler_sha256"]]
            lines.append("\t".join(words))
        if verbose:
            print(name, role, size, "B", "text changes", ",".join(sorted(changed)) or "none",
                  "field label mismatches", doc["data"]["literal_errors"])
    for name, doc in docs.items():
        d = doc["comparison"]
        exact = doc["placement"]
        totals = {k: sum(d[label][k] for label in exact)
                  for k in ("native","native_ins","rela","outside","equal_raw")}
        doc["totals"] = totals
        if verbose:
            print(name, "checked sites", sum(len(x["native_sites"]) for x in doc["linked"]),
                  "text placements", len(exact), "bytes", totals["native"], "RELA", totals["rela"])
    native_frames = {k:private.serial(image.frame(a)) for k,a in PC.items()}
    return dict(target=SHA, frames=native_frames, comparisons=docs), "\n".join(lines)+"\n"


def compare_rebuild(reference, rebuilt):
    # v0 crate disambiguators, promoted temporary names and section numbers can
    # depend on the checkout path. Check bodies, all compiler field descriptors,
    # directed bindings, labels, actual literal data and frames independently.
    def token(s):
        # Follow the sibling block-store probe for v0 crate disambiguators
        # and the backreferences that count across them. Leave C names alone.
        if "_R" in s:
            s = re.sub(r"(Cs|B)[0-9A-Za-z]*_(?=[\dA-Z]|$)", r"\1_", s)
        if "_ZN" in s:
            s = re.sub(r"17h[0-9a-f]{16}E", "17hE", s)
        s = re.sub(r"anon\.[0-9a-f]{32}\.", "anon.", s)
        return re.sub(r"\.llvm\.\d+$", ".llvm", s)

    def stable(obj):
        rec = deepcopy(obj)
        rec.pop("index")
        if "last" in rec:
            rec["last"] = stable(rec["last"])
        rec["symbols"] = [token(s) for s in rec["symbols"]]
        rec["section"] = token(rec["section"])
        if "data" in rec and "file_ref" in rec["data"]:
            ref = rec["data"]["file_ref"]
            ref["symbol"] = token(ref["symbol"])
        for r in rec["relocations"]:
            r["symbol"] = token(r["symbol"])
            if "definition" in r:
                r["definition"] = r["definition"][0]
        return rec
    for name in CASES:
        require(reference[name].keys() == rebuilt[name].keys(), "missing sections")
        for label, expected in reference[name].items():
            require(stable(expected) == stable(rebuilt[name][label]), f"changed build {name} {label}")


def controls(base, image):
    def reject(reason, call):
        try:
            call()
        except ValueError:
            return
        raise AssertionError("accepted " + reason)
    runs = 0
    for label in sorted(RETAINED | {"submit"}):
        altered = deepcopy(base[label])
        b = bytearray.fromhex(altered["code"])
        b[0] ^= 1
        altered["code"] = b.hex()
        reject("opcode", lambda: place(image, label, altered))
        altered = deepcopy(base[label])
        altered["relocations"][0]["offset"] += 1
        reject("shifted RELA", lambda: place(image, label, altered))
        runs += 2
    rows = deepcopy(base)
    r = next(x for x in rows["block"]["relocations"] if x.get("to") == "encode")
    r["symbol"] = rows["journal"]["symbols"][0]
    reject("wrong definition", lambda: graph(image,rows))
    rows = deepcopy(base)
    ref = next(x for x in rows["route"]["relocations"] if x.get("to") == "outer_drop")
    ref["definition"] = [rows["inner_drop"]["file"], rows["inner_drop"]["index"]]
    reject("wrong local drop", lambda: graph(image,rows))
    rows = deepcopy(base)
    rows["encode"]["data"]["196"] = b"receiptz".hex()
    reject("different names for the two serializers", lambda: data(image,rows))
    rows = deepcopy(base)
    rows["height_journal"], rows["place_journal"] = rows["place_journal"], rows["height_journal"]
    reject("swapped equal-text journals", lambda: graph(image,rows))
    for label in ("concat","submit"):
        rows = deepcopy(base)
        rows[label]["data"]["file_ref"]["addend"] = 1
        reject("bad ABS64", lambda: data(image,rows))
    print("Rejected", runs, "text or field corruptions, three wrong children, one renamed label and two bad file pointers")


def main():
    ap = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    ap.add_argument("--work", type=Path, help="fresh build directory from build.sh")
    ap.add_argument("--output", type=Path, help="export a new snapshot to a fresh directory")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    require(not args.output or args.work is not None, "export needs compiler output")
    image = private.unwind.load_target()
    require(private.unwind.SHA256 == SHA and image.fdes[PC["block"]]["end"] == 0x5828F7B, "release #115")
    check_roots(image)
    print("Linux x86-64 #115", SHA)
    if args.work:
        observed = {n:Archive(args.work / n).read() for n in CASES}
        doc, matrix = report(observed, image, bool(args.output))
    if args.output:
        binary, records = pack(observed)
        args.output.mkdir()
        (args.output / "bodies.bin").write_bytes(binary)
        (args.output / "records.json").write_text(dumps(records))
        (args.output / "results.json").write_text(dumps(doc))
        (args.output / "matrix.tsv").write_text(matrix)
    folder = args.output or HERE
    cases = unpack(folder)
    result, tsv = report(cases, image, not args.output)
    require((folder / "results.json").read_text() == dumps(result), "stored comparison")
    require((folder / "matrix.tsv").read_text() == tsv, "stored matrix")
    if args.work:
        compare_rebuild(cases, observed)
        require(result == doc and tsv == matrix, "different reproduction")
        print("Verified", len(CASES), "post-ThinLTO builds")
    if args.self_test:
        controls(cases["linked"],image)
    print("No new window or gate claim.")


if __name__ == "__main__":
    main()

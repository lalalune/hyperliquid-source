"""RE-002 #11389. Predict Axum RouteFuture and HTTP request teardown operands."""
import argparse
from collections import defaultdict
from io import BytesIO
import json
from pathlib import Path
import runpy
import subprocess
from tempfile import TemporaryDirectory
import tomllib
from types import SimpleNamespace

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
W20 = HERE.parent / "RE-001-node115-wave20-unattributed-a-census"
W5 = W20 / "harness/w5_http_h2_tokio_rpc"
HSE = HERE.parent / "RE-002-i3929-harness-same-extent-census"
q = SimpleNamespace(**runpy.run_path(str(HERE.parent / "RE-002-node115-tokio-worker-drops/rebuild.py")))
p, check, digest = q.p, q.check, q.digest
PINS = {"Cargo.toml": "42e7dd483e305c500acf8e019845734c36f9d81c9e43dd88fce5f1a6e9c2b802",
        "Cargo.lock": "34901eacb63867773700225be8805e3050d40c6a3996ed1d54c81abe35d29db7",
        "src/main.rs": "ecb07391f99d737d95e3cde826530fe0bd48d5d513c6870ef7168e126fe2184b"}
ROUTE = 0x2A981D0
LENGTHS = {**dict.fromkeys((0x14D3D00, 0x15A88B0, 0x15B9330, 0x172EAB0, 0x174CC70, 0x2A93740,
                            0x2C824F0, 0x2DD7E20), 79),
           **dict.fromkeys((0x15BF830, 0x17338F0, 0x2ABE540, 0x2CA21A0), 66), ROUTE: 488}
# (caller extent, wrapper field, Parts field, first Body field, second Body field)
CONTEXTS = [
    (261, 217, 120, 144, 243), (308, 264, 166, 195, 290), (318, 274, 176, 205, 300),
    (378, 313, 206, 232, 250), (516, 431, 147, 160, 455),
    (500, 475, 45, 57, 250), (549, 465, 180, 192, 437), (356, 324, 194, 209, 273),
    (738, 707, 395, 407, 595), (1926, 1688, 1866, 1881, 1910), (1659, 1486, 1599, 1614, 1643),
]
PATTERNS = {488: "ptr113drop_in_place$LT$axum..routing..route..RouteFuture",
            239: "ptr153drop_in_place$LT$http..response..Response",
            180: "ptr41drop_in_place$LT$http..request..Parts",
            66: "ptr74drop_in_place$LT$http..request..Request",
            79: "ptr102drop_in_place$LT$core..option..Option$LT$http..request..Request"}


def compile_fresh(deps, root):
    for path, pin in PINS.items():
        check(digest((W5 / path).read_bytes()) == pin, "W5 source " + path)
    libs = []
    for name, need in tomllib.loads((W5 / "Cargo.toml").read_text(encoding="utf-8"))["dependencies"].items():
        version = (need if isinstance(need, str) else need["version"]).lstrip("=")
        label = name.replace("-", "_")
        candidates = sorted(deps.glob("lib" + label + "-*.rlib"))
        if len(candidates) > 1:
            candidates = [f for f in candidates if "/" + name + "-" + version + "/" in
                          (deps / (f.stem[3:] + ".d")).read_text(encoding="utf-8")[:1024]]
        lib, = candidates
        libs.extend(["--extern", f"{label}={lib}"])
    subprocess.run(["rustc", "+1.95.0", "--crate-name", W5.name, "--crate-type=bin", "--edition=2021",
                    "-Copt-level=3", "-Coverflow-checks=yes", "--emit=obj", "-Clto=thin", "--out-dir", root,
                    "-Ccodegen-units=16", "-Ldependency=" + str(deps), *libs, W5 / "src/main.rs"], check=True)
    return extract(root)


def extract(root):
    units, names, variants = {}, {}, defaultdict(set)
    for obj in sorted(root.glob("w5*.w5*.rcgu.o")):
        for symbol, unit in q.extract(obj).items():
            n = len(unit[0])
            if PATTERNS[488] in symbol:
                variants["RouteFuture"].add(n)
            if n not in PATTERNS or PATTERNS[n] not in symbol:
                continue
            check(names.setdefault(n, symbol) == symbol, "same symbol")
            original = units.setdefault(n, unit)
            # Multiple witness copies share bytes and relocation positions.
            # Local merged aliases may differ in the auxiliary 180/239-byte
            # sections. No such choice is made for the three subject types.
            check(original[0] == unit[0] and q.all_fields(original) == q.all_fields(unit), "compiler sections")
            if n in (66, 79, 488):
                check(original == unit, "same subject bindings")
    check(set(units) == set(PATTERNS), "all five roles")
    alternatives = sorted(variants["RouteFuture"])
    check(alternatives == [144, 422, 452, 488, 582], "other RouteFuture controls")
    print("RouteFuture compiler extents", alternatives)
    return units, names, alternatives


def predict(image, starts, units, names):
    text = ELFFile(BytesIO(image)).get_section_by_name(".text")
    bias = text["sh_addr"] - text["sh_offset"]
    by_size = defaultdict(list)
    for a, end in starts.items():
        if a in LENGTHS:
            check(not any(image[a-bias:end-bias]), "redaction")
        else:
            by_size[end-a].append(a)

    def code(a):
        check(a not in LENGTHS, "held out")
        return image[a-bias:starts[a]-bias]

    def field(a, off):
        return a + off + 4 + q.bytes_at(code(a), off)

    def matches(n):
        return sorted(a for a in by_size[n] if
                      p.compare(units[n][0], code(a), q.all_fields(units[n]))["relocation_qualified"])

    parts, responses = matches(180), matches(239)
    check(len(parts) == 9 and len(responses) == 4, "candidate multiplicity")
    refs = defaultdict(list)
    for n, req, part, first, last in CONTEXTS:
        for caller in by_size[n]:
            b = code(caller)
            if any(b[pos-1] not in (0xe8, 0xe9) for pos in (req, part, first, last)):
                continue
            child, h, body = (field(caller, i) for i in (req, part, first))
            if starts.get(child, 0) - child not in (66, 79) or h not in parts or (
                    starts.get(body) != body + 694 or body != field(caller, last)):
                continue
            refs[child].append((caller, (req, part, first, last), h, body))
    # A real counterexample to grouping by common callers alone. Two PathRouter
    # variants agree on a local Parts/Body pair but call a distinct request copy.
    bad, = [a for a, rs in refs.items() if len({(h, b) for c, f, h, b in rs}) > 1]
    check(bad not in LENGTHS and {starts[c]-c for c, f, h, b in refs[bad]} == {738, 1659, 1926},
          "conflicting request control")
    local, = {(h, b) for c, f, h, b in refs[bad] if starts[c]-c in (1659, 1926)}
    remote, = {(h, b) for c, f, h, b in refs[bad] if starts[c]-c == 738}
    check((field(bad, 8), field(bad, 30), field(bad, 48)) == (remote[0], remote[1], remote[1]),
          "excluded request conflict")
    print("Excluded", hex(bad), "two inconsistent caller pairs")
    # Axum branch. Require the other matching request, its optional wrapper,
    # a separate incoming dispatch and repeated links to the same Hyper Body.
    h, body = local
    optional, = [a for a in matches(79) if field(a, 21) == h and field(a, 43) == field(a, 61) == body]
    request, = [a for a in matches(66) if field(a, 8) == h and field(a, 30) == field(a, 48) == body]
    check(field(0x2AAACD0, 25) == ROUTE and field(0x2A6B880, 631) == ROUTE and
          field(0x2A6B880, 905) == request and field(0x2B018E0, 2004) == ROUTE and
          field(0x2B018E0, 14448) == field(0x2B018E0, 14848) == body, "disjoint incoming links")
    # Match all three shared concrete symbols between request and response.
    shared = [(9, 56), (26, 76), (202, 162)]
    symbols = {n: {f["offset"]: s for f, s in u[1]} for n, u in units.items()}
    check(all(symbols[239][x] == symbols[180][y] for x, y in shared), "shared fields")
    response, = [a for a in responses if all(field(a, x) == field(h, y) for x, y in shared)]
    receiver = {names[239]: response, names[79]: optional}
    common = {}
    for n, a in ((180, h), (239, response), (79, optional), (66, request)):
        for i, s in symbols[n].items():
            if s in ("_rjem_sdallocx", "_Unwind_Resume") or "panic_in_cleanup" in s:
                check(common.setdefault(s, field(a, i)) == field(a, i), "runtime symbol disagreement")
    check(len(common) == 3, "complete runtime set")
    body_name = symbols[488][166]
    check("hyper..body..body..Body" in body_name and body_name == symbols[79][43] == symbols[66][30],
          "same Hyper Body")
    check(set(refs) == set(LENGTHS) - {ROUTE} | {bad}, "caller coverage")
    plans = {}
    for a, n in LENGTHS.items():
        deps = dict(common)
        if a == ROUTE:
            deps.update(receiver)
            pair = local
        else:
            pair, = {(x, y) for c, f, x, y in refs[a]}
        deps.update({names[180]: pair[0], body_name: pair[1]})
        u = units[n]
        needed = {s: deps[s] for f, s in u[1]}
        result = q.place(u, a, needed)
        for i in range(len(u[1])):
            check(result != q.place(u, a, needed, i), "shifted reference")
        if n == 488:
            for other in set(responses) - {response}:
                check(result != q.place(u, a, {**needed, names[239]: other}), "other response")
        plans[a] = result, {s: hex(value) for s, value in needed.items()}
    proof = dict(callers={hex(a): [dict(caller=hex(c), offsets=f, parts=hex(x), body=hex(y))
                                   for c, f, x, y in rows] for a, rows in refs.items()},
                 excluded=hex(bad), responses=list(map(hex, responses)), parts=list(map(hex, parts)),
                 shared_fields=shared, request=hex(request), optional=hex(optional), response=hex(response),
                 incoming={"0x2aaacd0": [25], "0x2a6b880": [631, 905], "0x2b018e0": [2004, 14448, 14848]})
    return plans, proof


def rebuild(units, names, controls):
    image = (p.ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(digest(image) == p.TARGET, "target")
    _, frames, _ = p.fde_extents(image)
    starts = {f["start"]: f["end"] for f in frames if f["section"] == ".text"}
    text = ELFFile(BytesIO(image)).get_section_by_name(".text")
    bias = text["sh_addr"] - text["sh_offset"]
    masked = bytearray(image)
    for a, n in LENGTHS.items():
        check(starts[a] == a+n, "complete FDE")
        masked[a-bias:a-bias+n] = bytes(n)
    plans, witnesses = predict(bytes(masked), starts, units, names)
    del masked
    prior = {}
    for path, data in ((W20, "windows.json"), (HSE, "census.json")):
        pool = (path / "bodies.bin").read_bytes()
        for r in json.loads((path / data).read_bytes())["records"]:
            a = r["start"]
            if a in LENGTHS and ((a == ROUTE) == (path == W20)):
                pos = r["source_offset"]
                prior[a] = pool[pos:pos+LENGTHS[a]]
    raw, placed, records = bytearray(), bytearray(), []
    for a, n in sorted(LENGTHS.items()):
        native = image[a-bias:a-bias+n]
        u = units[n]
        check(u[0] == prior[a], "previous compiler")
        fields = q.all_fields(u)
        before = p.compare(u[0], native, fields)
        prediction, proof = plans[a]
        check(before["relocation_qualified"] and prediction == native and not before["raw_equal"], "placement")
        p.verify_mutations(u[0], native, fields)
        p.verify_mutations(prediction, native, [])
        prefix = "node115-w20-unattributed-a-" if n == 488 else "node115-i3929-hse-"
        records.append(dict(id=prefix + format(a, "x"), start=a, end=a+n, source_offset=len(raw),
                            source_body_sha256=digest(u[0]), target_body_sha256=digest(native),
                            placed_sha256=digest(prediction), raw=before, placed=p.compare(prediction, native, []),
                            relocations=fields, symbols=[k for f, k in u[1]], bindings=proof))
        raw.extend(u[0])
        placed.extend(prediction)
        print(hex(a), "raw", before["raw_equal_bytes"], "fields", len(fields), "placed", n)
    check(len(placed) == 1384 and sum(len(r["relocations"]) for r in records) == 73, "totals")
    print("Prior and fresh raw", sum(r["raw"]["raw_equal_bytes"] for r in records), "of", len(placed))
    print("1092/1092 literals, 73/73 fields, 1384/1384 linked, zero masks")
    print("Rejected 1092 literal flips, 73 omissions, 73 shifts, 3 response alternatives and 1384 placed flips")
    return bytes(raw), bytes(placed), dict(target_sha256=p.TARGET, source_symbols=names, controls=controls,
                                          witnesses=witnesses, records=records)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("deps", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    with TemporaryDirectory() as tmp:
        units = compile_fresh(args.deps.resolve(), Path(tmp))
    raw, placed, report = rebuild(*units)
    for name, data in (("bodies.bin", raw), ("placed.bin", placed),
                       ("records.json", json.dumps(report, indent=2, sort_keys=True).encode() + b"\n")):
        path = HERE / name
        if args.write:
            path.write_bytes(data)
        check(path.read_bytes() == data, name + " drift")
        print(digest(data), name)


if __name__ == "__main__":
    main()

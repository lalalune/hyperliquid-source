"""RE-002 #11389. Recover all Hyper WriteBuf placements with 118-byte FDEs held out."""
import argparse
from collections import Counter, defaultdict
from io import BytesIO
import json
from pathlib import Path
import runpy
import subprocess
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
PROTO = HERE.parent / "RE-002-node115-hyper-axum-proto"
W6 = HERE.parent / "RE-001-node115-wave20-unattributed-a-census/harness/w6_h2_hyper_tokio_exact"
HSE = HERE.parent / "RE-002-i3929-harness-same-extent-census"
VEC = HERE.parent / "RE-002-node115-thinlto-external-slots-link"
q = SimpleNamespace(**runpy.run_path(str(HERE.parent / "RE-002-node115-tokio-worker-drops/rebuild.py")))
p, check, digest = q.p, q.check, q.digest
PRIOR = "3154441a398285eba8de9a00cbc6fa5f31da9b7061aabd118a21e54b56885d2c"
HELPERS = {
    534676: "1ae6f75a3341ce5c68041b4d5ca3203c145906cd978e2578793e9853806c9b51",
    569609: "18a27f0b6264b13ec95b6ce2a1571a64587d5040b9921471ad0e8a9ed44c90a9",
    637440: "a31f51235c93e5c777a416edffc2f8cca6b5c561e8583124b5087c0eaf0b08ae",
}
# FDE length -> independent call operand offsets for VecDeque and WriteBuf.
PAIRS = {216: (71, 184), 234: (113, 216), 253: (108, 221), 269: (80, 224),
         317: (136, 285), 321: (189, 303), 774: (289, 694), 792: (307, 712), 802: (317, 722)}


def compile_fresh(deps, root):
    check(digest((W6 / "Cargo.lock").read_bytes()) ==
          "33d2a698b1540f51e6d9fa13c6526d966629de4c27840b82c85e31da162eba57", "W6 lock")
    libs = []
    for name in ("axum", "hyper", "tikv_jemallocator"):
        lib, = sorted(deps.glob("lib" + name + "-*.rlib"))
        libs += ["--extern", f"{name}={lib}"]
    subprocess.run(["rustc", "+1.95.0", "--crate-name", "proto", "--crate-type=bin", "--edition=2021",
                    "-Copt-level=3", "-Coverflow-checks=yes", "--emit=obj", "-Clto=thin", "--out-dir", root,
                    "-Ccodegen-units=4", "-Ldependency=" + str(deps), *libs, PROTO / "main.rs"], check=True)
    units = defaultdict(list)
    for obj in sorted(root.glob("proto.proto.*.rcgu.o")):
        for sym, unit in q.extract(obj).items():
            if unit not in units[sym]:
                units[sym].append(unit)

    def select(pattern, size):
        (symbol, unit), = [(s, u) for s, variants in units.items() for u in variants
                           if pattern in s and len(u[0]) == size]
        return symbol, unit

    key, buf = select("drop_in_place$LT$hyper..proto..h1..io..WriteBuf", 118)
    check(digest(buf[0]) == PRIOR, "same compiler bytes as HSE")
    pin, body = select("drop_in_place$LT$core..pin..Pin", 179)
    # The two fresh callers give a direct compiler check on the paired call roles.
    roles = {}
    for pattern, size in (("drop_in_place$LT$hyper..proto..h1..conn..Conn", 269), ("10into_inner", 321)):
        name, u = select(pattern, size)
        fields = {f["offset"]: k for f, k in u[1]}
        v, w = PAIRS[size]
        check(fields[v] == buf[1][1][1] and fields[w] == key, "independent paired symbols")
        roles[size] = (name, u)
    return key, buf, pin, body, roles


def predict(redacted, starts, buf, body, roles):
    text = ELFFile(BytesIO(redacted)).get_section_by_name(".text")
    bias = text["sh_addr"] - text["sh_offset"]
    by_size = defaultdict(list)
    for a, end in starts.items():
        by_size[end-a].append(a)
        if end-a == 118:
            check(not any(redacted[a-bias:end-bias]), "redaction")

    def code(a):
        check(starts[a]-a != 118, "held out")
        return redacted[a-bias:starts[a]-bias]

    def field(a, pos):
        return a + pos + 4 + q.bytes_at(code(a), pos)

    def unique(unit):
        hit, = [a for a in by_size[len(unit[0])] if p.compare(unit[0], code(a), q.all_fields(unit))["relocation_qualified"]]
        return hit

    marker = unique(body)
    deps = {}
    for f, sym in body[1]:
        value = field(marker, f["offset"])
        check(deps.setdefault(sym, value) == value, "allocator or unwind conflict")
    check(set(deps) == {"_rjem_sdallocx", "_Unwind_Resume"}, "pinned body")
    helpers = {}
    pool = (VEC / "linked-code.bin").read_bytes()
    for off, h in HELPERS.items():
        template = pool[off:off+420]
        check(digest(template) == h and template[344:349] == b"\xe8" + bytes(4), "VecDeque template")
        loc, = [a for a in by_size[420] if code(a)[:345] == template[:345] and code(a)[349:] == template[349:]
                and field(a, 345) in by_size[153]]
        helpers[loc] = off
    check(len(helpers) == 3, "all VecDeque alternatives")
    confirmed = {unique(u): sym for sym, u in roles.values()}
    check(len(confirmed) == 2, "two fresh caller sections")
    vec = buf[1][1][1]
    check("VecDeque" in vec, "vector cleanup")
    result, classes = {}, Counter()
    for size, (v, w) in sorted(PAIRS.items()):
        for caller in by_size[size]:
            data = code(caller)
            if data[v-1] != 0xe8 or data[w-1] != 0xe8:
                continue
            callee = field(caller, v)
            a = field(caller, w)
            if callee not in helpers or starts.get(a) != a + 118:
                continue
            check(a not in result, "multiple possible callers")
            bindings = {**deps, vec: callee}
            candidate = q.place(buf, a, bindings)
            for other in helpers.keys() - {callee}:
                check(q.place(buf, a, {**deps, vec: other}) != candidate, "ambiguous VecDeque")
            for i in range(len(buf[1])):
                check(q.place(buf, a, bindings, i) != candidate, "displacement perturbation")
            result[a] = candidate, dict(caller=hex(caller), caller_bytes=size, helper_offset=v, buffer_offset=w,
                                        disposition={s: hex(k) for s, k in bindings.items()})
            classes[callee] += 1
    check(len(result) == 18 and sorted(classes.values()) == [4, 7, 7], "coverage")
    check(set(confirmed) <= {int(w["caller"], 16) for _, w in result.values()}, "caller association")
    print("Held out", len(by_size[118]), "118-byte FDEs")
    print("Helper classes", {hex(a): classes[a] for a in sorted(classes)})
    return result, dict(pinned_body=hex(marker), pinned_fields=[f["offset"] for f, _ in body[1]],
                        helpers={hex(k): v for k, v in helpers.items()},
                        paired_compiler_callers={hex(k): v for k, v in confirmed.items()})


def rebuild(key, buf, pin, body, roles):
    image = (p.ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(digest(image) == p.TARGET, "target")
    _, frames, _ = p.fde_extents(image)
    starts = {f["start"]: f["end"] for f in frames if f["section"] == ".text"}
    text = ELFFile(BytesIO(image)).get_section_by_name(".text")
    bias = text["sh_addr"] - text["sh_offset"]
    masked = bytearray(image)
    for a, end in starts.items():
        if end-a == 118:
            masked[a-bias:end-bias] = bytes(118)
    plans, witnesses = predict(bytes(masked), starts, buf, body, roles)
    del masked
    old = {r["start"]: r for r in json.loads((HSE / "census.json").read_bytes())["records"] if r["bytes"] == 118}
    pool = (HSE / "bodies.bin").read_bytes()
    raw, placed, records = bytearray(), bytearray(), []
    for a, (prediction, proof) in sorted(plans.items()):
        pos = old[a]["source_offset"]
        native = image[a-bias:a-bias+118]
        check(pool[pos:pos+118] == buf[0], "prior compiler")
        fields = q.all_fields(buf)
        before = p.compare(buf[0], native, fields)
        check(before["relocation_qualified"] and prediction == native and not before["raw_equal"], "placement")
        p.verify_mutations(buf[0], native, fields)
        p.verify_mutations(prediction, native, [])
        records.append(dict(id="node115-i3929-hse-" + format(a, "x"), start=a, end=a+118,
                            source_offset=len(raw), source_body_sha256=digest(buf[0]), prior_offset=pos,
                            target_body_sha256=digest(native), placed_sha256=digest(prediction), raw=before,
                            placed=p.compare(prediction, native, []), relocations=fields, bindings=proof))
        raw.extend(buf[0])
        placed.extend(prediction)
        print(hex(a), "raw", before["raw_equal_bytes"], "helper", proof["disposition"][buf[1][1][1]], "placed 118")
    check(len(placed) == 2124, "linked size")
    print("Prior and compiler raw", sum(r["raw"]["raw_equal_bytes"] for r in records), "of", len(placed))
    print("1764/1764 literals, 90/90 resolved fields, 2124/2124 linked, zero masks")
    print("Rejected 1764 literal flips, 90 omissions, 90 shifts, 36 helper alternatives and 2124 placed flips")
    return bytes(raw), bytes(placed), dict(target_sha256=p.TARGET, source_symbol=key, pinned_symbol=pin,
                                          symbols=[k for f, k in buf[1]], witnesses=witnesses, records=records)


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

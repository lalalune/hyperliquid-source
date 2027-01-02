"""RE-002 #11389. Recover the state-3 / state-4 Tokio sleep drop and both unwind paths."""
import argparse
from collections import defaultdict
from io import BytesIO
import json
from pathlib import Path
import runpy
import subprocess
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from elftools.elf.elffile import ELFFile
import unwind_compare_115 as unwind

HERE = Path(__file__).resolve().parent
PRIOR = HERE.parent / "RE-001-i3929-reversed-choice-blocks"
q = SimpleNamespace(**runpy.run_path(str(HERE.parent / "RE-002-node115-tokio-worker-drops/rebuild.py")))
p, check, digest = q.p, q.check, q.digest
VA = 0x2A95C40


def compile_fresh(build, out):
    check(digest((build / "harness/Cargo.lock").read_bytes()) ==
          "46f3a0b453e2e1c3cfffc28d50585cb8a8a05bae8252c4e56529fe02e68291c3", "P01 lock")
    deps = build / "target/release/deps"
    lib, = sorted(deps.glob("libtokio-*.rlib"))
    subprocess.run(["rustc", "+1.95.0", "--crate-type=lib", "--edition=2021", "-Copt-level=3",
                    "-Coverflow-checks=yes", "--emit=obj", "-Ccodegen-units=1", "--out-dir", out,
                    "-Ldependency=" + str(deps), "--extern", "tokio=" + str(lib), HERE / "nested.rs"], check=True)
    path = out / "nested.o"
    units = q.extract(path)
    names = {}
    for role, n in (("outer", 253), ("wait", 114), ("chain", 126), ("packed", 252), ("swapped", 257)):
        name, = [x for x in units if "drop_in_place$LT$nested.." + role + ".." in x]
        names[role] = name
        check(len(units[name][0]) == n, role)
    print("Compiler extents", {r: len(units[s][0]) for r, s in names.items()})
    obj = unwind.Object(path.read_bytes())
    (_, section, offset, length), = [r for r in obj.functions() if names["outer"] in r[0]]
    check(length == 253, "symbol length")
    return units, names, obj.frame(section, offset)


def predict(redacted, starts, units, names):
    text = ELFFile(BytesIO(redacted)).get_section_by_name(".text")
    bias = text["sh_addr"] - text["sh_offset"]
    check(not any(redacted[VA-bias:starts[VA]-bias]), "held-out FDE")
    by_size = defaultdict(list)
    for a, end in starts.items():
        if a != VA:
            by_size[end-a].append(a)

    def code(a):
        check(a != VA, "held out")
        return redacted[a-bias:starts[a]-bias]

    def call(a, pos):
        check(code(a)[pos-1] == 0xe8, "direct call instruction")
        return field(a, pos)

    def field(a, pos):
        return a + pos + 4 + q.bytes_at(code(a), pos)

    def matches(name):
        unit = units[name]
        return sorted(a for a in by_size[len(unit[0])] if
                      p.compare(unit[0], code(a), q.all_fields(unit))["relocation_qualified"])

    outer = units[names["outer"]]
    timer, = set(s for f, s in outer[1] if "tokio..runtime..Timer" in s)
    sleep, = [s for s in units if "drop_in_place$LT$tokio..time..sleep..Sleep" in s]
    timers = matches(timer)
    check(len(timers) == 35, "timer candidates")
    # Each observed outer caller reaches a different 124-byte cleanup twice.
    # Each of those owns one of the 1206-byte callers of the hidden subject.
    pairs = [(0x2ACCEE0, 14358, 14557, 16053, 3877, 12293),
             (0x2AD0DB0, 14675, 14874, 16364, 4207, 12640)]
    parents, common, child_calls = set(), set(), []
    for a, i, j, k, x, y in pairs:
        check(call(a, i) == VA, "outer caller")
        parent = call(a, j)
        check(parent == call(a, k) and parent in by_size[124], "outer context")
        child = call(parent, 12)
        check(child in by_size[1206] and call(child, 354) == VA, "nested caller")
        parents.add(parent)
        child_calls.append([hex(a), i, j, k, hex(parent), hex(child)])
        shared = call(a, x)
        check(shared == call(a, y) and shared in by_size[124], "repeated shared helper")
        common.add(shared)
    check(len(parents) == 2 and len(common) == 1 and parents.isdisjoint(common), "caller families")
    for a, i in ((0x2A9F4A0, 54), (0x2A9F4A0, 92), (0x2AAD8A0, 17)):
        check(call(a, i) == VA, "other incoming call")

    sleeps = matches(sleep)
    sleep_va, = {call(a, 106) for a in parents | common}
    check(sleep_va in sleeps, "fresh Sleep cleanup")
    timer_va, = {call(a, 87) for a in parents | common}
    check(timer_va in timers, "fresh Timer cleanup")
    peers = {}
    for role in ("wait", "chain"):
        key = names[role]
        hits = matches(key)
        off = [f["offset"] for f, s in units[key][1] if s == timer]
        check(len(hits) == 10 and len(off) == 2, "suspension variants")
        peer, = [a for a in hits if all(field(a, i) == timer_va for i in off)]
        peers[role] = peer

    wanted = {s for f, s in outer[1]}
    bound, proof = {}, []
    for role, name, a in (("Sleep", sleep, sleep_va), ("wait", names["wait"], peers["wait"]),
                          ("chain", names["chain"], peers["chain"]), ("Timer", timer, timer_va)):
        for f, s in units[name][1]:
            if s not in wanted:
                continue
            i = f["offset"]
            value = field(a, i)
            check(f["kind"] in (4, 9) and f["addend"] == -4, "field encoding")
            check(bound.setdefault(s, value) == value, "disjoint witness conflict")
            proof.append(dict(symbol=s, witness=role, address=hex(a), offset=i, value=hex(value)))
    check(set(bound) == wanted and bound[timer] == timer_va, "complete binding")
    for a in parents | common:
        check(field(a, 72) == timer_va, "same timer in tail")
        for off, source in ((36, 27), (53, 44), (95, 92), (114, 86), (120, 92)):
            check(field(a, off) == field(sleep_va, source), "independent runtime slots")
    result = q.place(outer, VA, bound)
    for i in range(len(outer[1])):
        check(q.place(outer, VA, bound, i) != result, "shifted operand")
    for other in set(timers) - {timer_va}:
        check(q.place(outer, VA, {**bound, timer: other}) != result, "other timer")
    return result, dict(caller_paths=child_calls, shared_124=hex(next(iter(common))),
                        timer_alternatives=list(map(hex, timers)), sleep_alternatives=list(map(hex, sleeps)),
                        timer=hex(timer_va), sleep=hex(sleep_va), inputs=proof)


def review_unwind(obj, image):
    target = unwind.Image(image, unwind.TARGET_NAMES).frame(VA)
    check(not unwind.differences(obj, target) and unwind.cause(obj, target) == "equal", "unwind")
    sites = [(63, 9, 201, 0), (110, 45, 224, 0), (174, 9, 201, 0), (183, 28, 0, 0),
             (211, 5, 218, 1), (234, 5, 247, 1), (239, 14, 0, 0)]
    check(obj["sites"] == target["sites"] == sites and obj["filters"] == target["filters"], "call sites")
    for name in ("lsda", "cfa", "cie"):
        original = obj[name]
        for i in range(len(original)):
            corrupt = original[:i] + bytes([original[i] ^ 1]) + original[i+1:]
            check(unwind.differences({**obj, name: corrupt}, target) == [name], "unwind corruption")
    print("Unwind equal", unwind.FIELDS, "sites", len(sites))
    return {k: v.hex() if isinstance(v, bytes) else v for k, v in obj.items() if k != "start"}


def rebuild(units, names, frame):
    image = (p.ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(digest(image) == p.TARGET, "node target")
    _, frames, _ = p.fde_extents(image)
    starts = {f["start"]: f["end"] for f in frames if f["section"] == ".text"}
    check(starts[VA] == VA + 253, "complete FDE")
    text = ELFFile(BytesIO(image)).get_section_by_name(".text")
    offset = VA - text["sh_addr"] + text["sh_offset"]
    hidden = bytearray(image)
    hidden[offset:offset+253] = bytes(253)
    result, proof = predict(bytes(hidden), starts, units, names)
    del hidden
    native = image[offset:offset+253]
    data = (PRIOR / "bodies.bin").read_bytes()
    check(digest(data) == "f04063e1eb3af1136b04b9f8d34ac4ea7d96c20e2cf6b212bbfdab98733cf750", "control")
    earlier, = json.loads((PRIOR / "records.json").read_bytes())["records"]
    old = p.compare(data, native, earlier["relocations"])
    check(old["non_relocation_difference_offsets"] == [45, 92, 140, 168, 210, 233], "old branch order")
    unit = units[names["outer"]]
    raw, fields = unit[0], q.all_fields(unit)
    direct = p.compare(raw, native, fields)
    check(direct["relocation_qualified"] and result == native and len(fields) == 10, "linked code")
    p.verify_mutations(raw, native, fields)
    p.verify_mutations(result, native, [])
    unwind_proof = review_unwind(frame, image)
    print("Prior", old["raw_equal_bytes"], "raw", direct["raw_equal_bytes"], "of 253")
    print("213/213 literals, 10 fields, 253/253 placed, zero masks")
    print("Rejected 34 other timers, 213 literal flips, 10 shifted and 10 omitted fields and 253 placed flips")
    row = dict(id="node115-reversed-choice-blocks-2a95c40", start=VA, end=VA+253, source_offset=0,
               source_body_sha256=digest(raw), target_body_sha256=digest(native), placed_sha256=digest(result),
               source_symbol=names["outer"], prior=old, raw=direct, placed=p.compare(result, native, []),
               relocations=fields, symbols=[s for f, s in unit[1]])
    controls = {role: dict(symbol=names[role], size=len(units[names[role]][0]),
                           sha256=digest(units[names[role]][0])) for role in ("packed", "swapped")}
    return raw, result, dict(target_sha256=p.TARGET, records=[row], witnesses=proof,
                             controls=controls, unwind=unwind_proof)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("build", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    with TemporaryDirectory() as tmp:
        units = compile_fresh(args.build.resolve(), Path(tmp))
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

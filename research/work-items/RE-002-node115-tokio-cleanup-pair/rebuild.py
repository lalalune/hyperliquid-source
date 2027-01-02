"""RE-002 #11389. Place both Tokio traced cleanup bodies without assigning either caller."""
import argparse
from collections import defaultdict
from io import BytesIO
import json
from pathlib import Path
import runpy
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
DROPS = HERE.parent / "RE-002-node115-tokio-worker-drops"
q = SimpleNamespace(**runpy.run_path(str(DROPS / "rebuild.py")))
p, check, digest = q.p, q.check, q.digest
SUBJECT = (0x15BD8F0, 0x15BE640)
SPAWNS = (0x15C94A0, 0x15C96A0, 0x15C98C0, 0x15C9D40, 0x15CA0B0, 0x15CA2D0,
          0x15CA570, 0x15CAC30, 0x15CAED0)
HELD = SUBJECT + SPAWNS


def order(obj):
    elf = ELFFile(BytesIO(obj.read_bytes()))
    return [s.name.removeprefix(".text.").split(".llvm.")[0] for s in elf.iter_sections()
            if s.name.startswith(".text._ZN4core3ptr")]


def compile_inputs(build):
    # Rebuild the helper module and its earlier O3 controls. Obtain the actual
    # unplaced subject sections from the ordinary Rust ThinLTO object.
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        linked, _, _ = q.compile_units(build, root)
        obj, = [f for f in sorted((root / "worker").glob("watch.sched.*.rcgu.o")) if p.sections(f)]
        direct = q.extract(obj)
        orders = {"rustc16": order(obj), "linked_o3": order(root / "module.o")}
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        deps = q.w.inputs(build, root / "deps")
        q.w.compile_worker(deps, root / "worker", 12)
        obj, = [f for f in sorted((root / "worker").glob("watch.sched.*.rcgu.o")) if p.sections(f)]
        alternate = q.extract(obj)
        orders["rustc12"] = order(obj)
    names = [s for s, (d, _) in direct.items() if len(d) == 94]
    check(len(names) == 2 and any("with_current" in s for s in names)
          and any("spawn_inner" in s and "with_current" not in s for s in names), "cleanup pair")
    unit = direct[names[0]]
    for table in (direct, alternate, linked):
        candidates = [u for s, u in table.items() if len(u[0]) == 94]
        check(len(candidates) == 2 and candidates[0] == candidates[1], "identical units")
        check(candidates[0][0] == unit[0] and q.all_fields(candidates[0]) == q.all_fields(unit),
              "compiler variation")
    check(digest(unit[0]) == "1fd2fe5b9f2e024ac305f58ccb147a1252444c3ab44c23c68a4ed03c5419c182",
          "prior compiler pool")
    return unit, names, linked, orders


def predict(redacted, starts, unit, linked):
    elf = ELFFile(BytesIO(redacted))
    text = elf.get_section_by_name(".text")
    bias = text["sh_addr"] - text["sh_offset"]
    got, _ = p.bindings(elf)
    by_size = defaultdict(list)
    for a, end in starts.items():
        if a in HELD:
            check(not any(redacted[a-bias:end-bias]), "redaction")
        else:
            by_size[end-a].append(a)

    def code(a):
        check(a not in HELD, "held-out read")
        return redacted[a-bias:starts[a]-bias]

    def field(a, pos, op=b"\xe8"):
        data = code(a)
        check(data[pos-len(op):pos] == op, "independent operand")
        return a+pos+4+q.bytes_at(data, pos)

    def matches(other):
        return [a for a in by_size[len(other[0])] if
                p.compare(other[0], code(a), q.all_fields(other))["relocation_qualified"]]

    # No earlier placement data. Search the new unplaced compiler section and
    # take the instrument destructor's address from the matching sibling FDE.
    monitor, = [u for s, u in linked.items() if len(u[0]) == 371 and "spawn_inner" in s]
    traced, = matches(monitor)
    operand, = [f["offset"] for f, s in monitor[1] if "Instrumented" in s]
    instrument = field(traced, operand)
    inst, = [u for s, u in linked.items() if "Instrumented" in s and len(u[0]) == 149]
    candidates = matches(inst)
    check(len(candidates) == 5 and instrument in candidates, "149-byte domain")
    span = field(instrument, 131)
    inner = field(instrument, 112)
    check(field(instrument, 8) == 0x14FB5F0 and field(span, 105) == inner, "instrument chain")
    for dest, n in ((span, 123), (inner, 35)):
        candidate, = [u for s, u in linked.items() if "tracing..span.." in s and len(u[0]) == n]
        check(dest in matches(candidate), "span or inner")
    check(field(0x15BA4B0, 306) == inner and field(0x15BA4B0, 380) == span, "separate cleanup path")

    # Only the raw 211-byte layout and compiler field descriptors participate.
    packet = q.METRICS
    raw = (packet / "bodies.bin").read_bytes()
    census = (packet / "census.json").read_bytes()
    check(digest(raw) == "99ead1fe94e0df54ac84ed0f7462fc0f094e0c7d25c215fed84d9a7fb7cc05e3"
          and digest(census) == "83661697b90d94ebe4b7868a9988c5506c3c8f3f7f1d42f0af83d13f00f4efef", "prior input")
    stub, = [r for r in json.loads(census)["records"] if r["role"] == "closure_drop"
             and r["end"]-r["start"] == 211]
    off = stub["source_offset"]
    plain, = matches((raw[off:off+211], [(f, "") for f in stub["relocations"]]))
    slot = field(plain, 116, b"\xff\x25")
    check(slot == field(plain, 193, b"\xff\x15") and starts[got[slot]] == got[slot]+127, "Arc release")
    unwind = field(plain, 201)
    panic = field(plain, 207, b"\xff\x15")
    check(unwind == 0x63F0A50 and unwind == field(instrument, 139), "verified unwind PLT")
    check(panic == field(instrument, 120, b"\xff\x15") == field(instrument, 145, b"\xff\x15")
          and got[panic] in starts, "cleanup panic")
    values = {"Instrumented": instrument, "9drop_slow": slot, "_Unwind_Resume": unwind,
              "panic_in_cleanup": panic}
    deps = {}
    slots = []
    for f, sym in unit[1]:
        key, = [k for k in values if k in sym]
        deps[sym] = values[key]
        slots.append(dict(symbol=sym, role=key, offset=f["offset"], address=hex(values[key])))
    check(len(slots) == 5 and set(deps.values()) == set(values.values()), "link roles")
    witnesses = dict(traced=hex(traced), traced_operand=operand, instrument_domain=list(map(hex, candidates)),
                     instrument=hex(instrument), span=hex(span), inner=hex(inner), plain=hex(plain),
                     arc=hex(got[slot]), panic=hex(got[panic]), bindings=slots)
    # Both compiler alternatives have identical inputs. Never choose a caller mapping.
    results = {}
    for a in SUBJECT:
        linked_body = q.place(unit, a, deps)
        changes = []
        for i in range(len(slots)):
            alt = q.place(unit, a, deps, i)
            diff = [k for k, (x, y) in enumerate(zip(alt, linked_body)) if x != y]
            check(diff, "shift mutation")
            changes.append(diff)
        results[a] = linked_body, changes
    return results, witnesses


def rebuild(unit, names, linked, orders):
    image = (p.ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(digest(image) == p.TARGET, "node #115")
    text = ELFFile(BytesIO(image)).get_section_by_name(".text")
    bias = text["sh_addr"] - text["sh_offset"]
    _, frames, _ = p.fde_extents(image)
    starts = {f["start"]: f["end"] for f in frames if f["section"] == ".text"}
    redacted = bytearray(image)
    for a in HELD:
        redacted[a-bias:starts[a]-bias] = bytes(starts[a]-a)
    predictions, witnesses = predict(bytes(redacted), starts, unit, linked)
    del redacted
    pool = bytearray()
    rows = []
    for a in SUBJECT:
        body, shifts = predictions[a]
        native = image[a-bias:starts[a]-bias]
        fields = q.all_fields(unit)
        raw = p.compare(unit[0], native, fields)
        check(raw["relocation_qualified"] and native == body, "placement")
        p.verify_mutations(unit[0], native, fields)
        p.verify_mutations(body, native, [])
        rows.append(dict(start=a, end=starts[a], source_offset=len(pool), source_body_sha256=digest(body),
                         target_body_sha256=digest(native), raw=raw, placed=p.compare(body, native, []),
                         shifted_target_differences=shifts))
        pool.extend(body)
        print(hex(a), "raw", raw["raw_equal_bytes"], "of", len(body), "placed exact")
    print("Rejected 148 raw and 188 placed literal flips, 10 omitted fields and 10 shifted targets")
    return unit[0], bytes(pool), dict(target_sha256=p.TARGET, held_out=list(map(hex, HELD)), records=rows,
                                     compiler_sha256=digest(unit[0]), symbols=names, compiler_fields=fields,
                                     witnesses=witnesses, section_order_control=orders)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("build", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    raw, placed, report = rebuild(*compile_inputs(args.build.resolve()))
    for name, data in (("bodies.bin", raw), ("placed.bin", placed),
                       ("records.json", json.dumps(report, indent=2, sort_keys=True).encode() + b"\n")):
        path = HERE / name
        if args.write:
            path.write_bytes(data)
        check(path.read_bytes() == data, name + " drift")
        print(digest(data), name)


if __name__ == "__main__":
    main()

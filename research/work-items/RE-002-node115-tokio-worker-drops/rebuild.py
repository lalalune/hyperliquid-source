"""RE-002 #11389. Link the metrics release and worker spawn modules. Hold out four target FDEs."""
import argparse
from collections import defaultdict
from io import BytesIO
import json
from pathlib import Path
import runpy
import struct
import subprocess
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
WORK = HERE.parent / "RE-002-node115-tokio-spawn-worker"
w = SimpleNamespace(**runpy.run_path(str(WORK / "rebuild.py")))
p, check, digest = w.p, w.check, w.digest
SUBJECT = {0x15BD700: 481, 0x15BDA90: 303, 0x15BDBC0: 371, 0x15C8D30: 446}
METRICS = HERE.parent / "RE-002-i11389-tokio-metrics-spawn"
LLC = ["llc", "-O3", "-filetype=obj", "-trap-unreachable", "-no-trap-after-noreturn",
       "-x86-relax-relocations=false", "-relocation-model=pic", "-function-sections", "-data-sections"]


def extract(path):
    elf = ELFFile(BytesIO(path.read_bytes()))
    tab = elf.get_section_by_name(".symtab")
    rel = {s["sh_info"]: s for s in elf.iter_sections() if s["sh_type"] == "SHT_RELA"}
    units = {}
    for s in tab.iter_symbols():
        i = s["st_shndx"]
        if not isinstance(i, int) or s["st_info"]["type"] != "STT_FUNC":
            continue
        sec = elf.get_section(i)
        if s["st_value"] != 0 or s["st_size"] != sec.data_size or i not in rel:
            continue
        name = s.name.split(".llvm.")[0]
        entries = []
        for e in rel[i].iter_relocations():
            ref = tab.get_symbol(e["r_info_sym"])
            label = ref.name or elf.get_section(ref["st_shndx"]).name.removeprefix(".text.")
            field = dict(offset=e["r_offset"], kind=e["r_info_type"], addend=e["r_addend"], width=4)
            if field["kind"] == 22:
                field["relaxation"] = "gottpoff-ie-le"
            entries.append((field, label.split(".llvm.")[0]))
        units[name] = sec.data(), entries
    return units


def roles(units):
    return {s: (d, f) for s, (d, f) in units.items()
            if s.startswith(p.SPAWN) or "spawn_inner$LT$sched..worker..outer" in s}


def compile_units(build, tmp):
    deps = w.inputs(build, tmp / "deps")
    out = tmp / "worker"
    w.compile_worker(deps, out, 16)
    objects = sorted(out.glob("watch.sched.*.rcgu.o"))
    # Identify the two modules by definitions and the release called from both monitors.
    main, = [o for o in objects if p.sections(o)]
    unlinked = extract(main)
    sources = roles(unlinked)
    monitors = [fields for data, fields in sources.values() if len(data) in (486, 376)]
    check(len(monitors) == 2, "monitors")
    release, = set.intersection(*[{sym for f, sym in fs if "9drop_slow" in sym} for fs in monitors])
    arc, = [o for o in objects if release in extract(o)]
    check(main != arc, "distinct modules")
    first, second = (o.with_suffix(".thin-lto-after-pm.bc") for o in (main, arc))
    merged = tmp / "linked.bc"
    subprocess.run(["llvm-link", "--only-needed", first, second, "-o", merged], check=True)
    built = {}
    controls = {}
    for label, input_bc, pipeline in [
        ("separate", first, "default<O3>"),
        ("link_only", merged, "no-op-module"),
        ("attributes", merged, "function-attrs,function(simplifycfg)"),
        ("O2", merged, "default<O2>"),
        ("O3", merged, "default<O3>"),
    ]:
        output = tmp / "module.o"
        subprocess.run(["opt", "-passes=" + pipeline, input_bc, "-o", tmp / "stage.bc"], check=True)
        subprocess.run([*LLC, "-o", output, tmp / "stage.bc"], check=True)
        units = extract(output)
        built[label] = units
        selected = roles(units)
        check(selected.keys() == sources.keys(), "role set")
        controls[label] = {k: dict(bytes=len(d), sha256=digest(d)) for k, (d, _) in sorted(selected.items())}
        print(label, "lengths", sorted(len(d) for d, _ in selected.values()))
    check(roles(built["link_only"]) == sources, "raw compiler controls")
    check(roles(built["O2"]) == roles(built["O3"]), "O2 and O3 section agreement")
    check(len(built["O3"][release][0]) == 30, "Arc release")
    return built["O3"], release, controls


def bytes_at(value, offset):
    return struct.unpack_from("<i", value, offset)[0]


def all_fields(unit):
    return [f for f, _ in unit[1]]


def resolver(redacted, starts, units, release):
    # No unredacted target image or source placement report enters this function.
    elf = ELFFile(BytesIO(redacted))
    text = elf.get_section_by_name(".text")
    bias = text["sh_addr"] - text["sh_offset"]
    got, locations = p.bindings(elf)
    deps = {}
    inputs = []
    by_size = defaultdict(list)
    for a, end in starts.items():
        if a in SUBJECT:
            check(not any(redacted[a-bias:end-bias]), "redaction")
        else:
            by_size[end-a].append(a)

    def code(a):
        check(a not in SUBJECT, "read from held-out body")
        return redacted[a-bias:starts[a]-bias]

    def field(a, pos, opcode=b"\xe8"):
        buf = code(a)
        check(buf[pos-len(opcode):pos] == opcode, "independent site")
        return a + pos + 4 + bytes_at(buf, pos)

    def jump(a):
        return field(a, 1, b"\xe9")

    def bind(name, value, provenance):
        check(deps.setdefault(name, value) == value, "conflicting link inputs")
        inputs.append(dict(symbol=name, value=hex(value), witness=provenance))

    def matches(a, name):
        data, fs = units[name]
        check(p.compare(data, code(a), [f for f, _ in fs])["relocation_qualified"], hex(a))

    def addresses(unit):
        data, fs = unit
        return [a for a in by_size[len(data)] if
                p.compare(data, code(a), [f for f, _ in fs])["relocation_qualified"]]

    def context(a, name):
        matches(a, name)
        for f, sym in units[name][1]:
            n = f["offset"]
            if "bind_new_task" in sym or "current_thread6Handle5spawn" in sym or "spawn_inner" in sym:
                continue
            imm = bytes_at(code(a), n)
            bind(sym, imm if f["kind"] == 22 else a+n+4+imm, [hex(a), n])

    # Published monitor and supervision paths, with repeated call checks.
    plain, = [name for name, (b, _) in units.items() if name.startswith(p.SPAWN) and len(b) == 511]
    traced, = [name for name, (b, _) in units.items() if name.startswith(p.SPAWN) and len(b) == 663]
    for a, name in [(0x15C94A0, plain), (0x15CA2D0, traced)]:
        context(a, name)
    parents = [(0x15C94A0, [174, 436, 460, 493], 0x15BD700),
               (0x15CA2D0, [190, 585, 609, 645], 0x15BDBC0),
               (0x15CA0B0, [133, 457, 482, 519], 0x15BDA90),
               (0x15CAED0, [133, 457, 482, 519], 0x15BDA90),
               (0x15EC6E0, [461], 0x15C8D30)]
    for a, positions, dest in parents:
        check({field(a, pos) for pos in positions} == {dest}, "caller address")
    # The same reporter reference in both independently identified supervision paths.
    reporter, = [s for s, (b, _) in units.items() if len(b) == 130 and "FnOnce" in s]
    for a, pos in [(0x15B73C0, 1647), (0x15B8E40, 314)]:
        dest = field(a, pos)
        matches(dest, reporter)
        bind(reporter, dest, [hex(a), pos])
    # Two distinct traced cleanup FDEs point to the instrument destructor.
    inst, = [s for s, (b, _) in units.items() if len(b) == 149 and "Instrumented" in s]
    for a in (0x15BD8F0, 0x15BE640):
        dest = field(a, 22)
        matches(dest, inst)
        bind(inst, dest, [hex(a), 22])
    metrics, = addresses(units[release])
    got_section = elf.get_section_by_name(".got")
    lo = got_section["sh_addr"]
    slot, = [k for k, d in got.items() if d == metrics and lo <= k < lo + got_section.data_size]
    bind(release, slot, ["unique Arc release", hex(metrics)])
    # Timer, scheduler Arcs, allocator, panic and unwind come from the crash watcher drop.
    watcher, = [s for s, (b, _) in units.items() if len(b) == 715 and "supervision..crasher" in s]
    watch, = addresses(units[watcher])
    context(watch, watcher)
    check(field(watch, 490) == field(watch, 575), "watcher timer")


    # The measured job's 211-byte cleanup is a unique complete-FDE match to the earlier
    # task layout probe. The current compile gives 201 bytes, retained as a negative.
    census = (METRICS / "census.json").read_bytes()
    pool = (METRICS / "bodies.bin").read_bytes()
    check(digest(census) == "83661697b90d94ebe4b7868a9988c5506c3c8f3f7f1d42f0af83d13f00f4efef"
          and digest(pool) == "99ead1fe94e0df54ac84ed0f7462fc0f094e0c7d25c215fed84d9a7fb7cc05e3", "task probe")
    stub, = [x for x in json.loads(census)["records"] if x["role"] == "closure_drop" and x["end"]-x["start"] == 211]
    offset = stub["source_offset"]
    drop, = addresses((pool[offset:offset+211], [(f, "") for f in stub["relocations"]]))

    # Select the multi-thread allocation by its vtable's poll thunk, then pair the
    # current-thread constructor by the common try_read_output callback at +24.
    multi = []
    for candidate in by_size[623]:
        if code(candidate)[127:130] != b"\x48\x8d\x05":
            continue
        table = field(candidate, 130, b"\x48\x8d\x05")
        if table in got and jump(got[table]) == 0x147E350:
            multi.append((candidate, table))
    (mt, table), = multi
    check(field(0x147E350, 0x147E3FF-0x147E350+1) == 0x15FE100 and
          field(0x15FE100, 0x15FE194-0x15FE100+1) == 0x14FC520, "plain worker poll")
    callback = jump(got[table+24])
    current = []
    for candidate in by_size[279]:
        if code(candidate)[55] != 0xe8:
            continue
        constructor = field(candidate, 56)
        if constructor not in by_size[335] or code(constructor)[97:100] != b"\x48\x8d\x05":
            continue
        other = field(constructor, 100, b"\x48\x8d\x05")
        if other+24 in got and jump(got[other+24]) == callback:
            current.append((candidate, constructor, other))
    (ct, constructor, other), = current
    worker, = [name for name, (b, _) in units.items() if name.startswith(p.SPAWN) and len(b) == 446]
    for f, sym in units[worker][1]:
        if "spawn_inner" in sym:
            check(len(units[sym][0]) == 201, "measured job control")
            bind(sym, drop, ["unique 211-byte task probe"])
        elif "bind_new_task" in sym:
            bind(sym, mt, [hex(table), hex(got[table]), "plain worker poll"])
        elif "current_thread6Handle5spawn" in sym:
            bind(sym, ct, [hex(constructor), hex(other), hex(callback)])
    check(len(units[next(s for s in deps if "runtime..Timer" in s)][0]) == 210, "Timer control")
    return deps, dict(inputs=inputs, locations=locations,
                      callers=[dict(caller=hex(a), offsets=v, destination=hex(t)) for a, v, t in parents])


def place(unit, a, deps, shift=None):
    result = bytearray(unit[0])
    for i, (f, sym) in enumerate(unit[1]):
        pos = f["offset"]
        value = deps[sym] + (8 if shift == i else 0)
        check(f["addend"] == -4 and result[pos:pos+4] == bytes(4), "unplaced compiler field")
        if f["kind"] == 22:
            rex, op, modrm = result[pos-3:pos]
            check(rex in (0x48, 0x4c) and op == 0x8b and modrm & 0xc7 == 5, "TLS mov")
            result[pos-3:pos] = bytes([0x48 | ((rex >> 2) & 1), 0xc7, 0xc0 | ((modrm >> 3) & 7)])
        else:
            check(f["kind"] in (2, 4, 9), "supported compiler field")
            value += f["addend"] - (a + pos)
        struct.pack_into("<i", result, pos, value)
    return bytes(result)


def rebuild(units, release, controls):
    image = (p.ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(digest(image) == p.TARGET, "wrong target")
    text = ELFFile(BytesIO(image)).get_section_by_name(".text")
    bias = text["sh_addr"] - text["sh_offset"]
    _, frames, _ = p.fde_extents(image)
    starts = {f["start"]: f["end"] for f in frames if f["section"] == ".text"}
    redacted = bytearray(image)
    for a, n in SUBJECT.items():
        check(starts[a] == a+n, "FDE")
        redacted[a-bias:a-bias+n] = bytes(n)
    deps, witnesses = resolver(bytes(redacted), starts, units, release)
    del redacted
    source = bytearray()
    linked = bytearray()
    rows = []
    for a, n in SUBJECT.items():
        names = sorted(s for s, (d, _) in roles(units).items() if len(d) == n)
        check(len(names) == (2 if n == 303 else 1), "role multiplicity")
        unit = units[names[0]]
        check(all(units[s] == unit for s in names), "sampler aliases")
        predicted = place(unit, a, deps)
        native = image[a-bias:a-bias+n]
        fields = all_fields(unit)
        raw = p.compare(unit[0], native, fields)
        check(raw["relocation_qualified"] and predicted == native, "placed body")
        p.verify_mutations(unit[0], native, fields)
        changed = []
        for i in range(len(fields)):
            altered = place(unit, a, deps, i)
            positions = [j for j, (x, y) in enumerate(zip(altered, native)) if x != y]
            check(positions, "link target mutation")
            changed.append(positions)
        rows.append(dict(id=f"node115-tokio-worker-{a:x}", start=a, end=a+n, source_offset=len(source),
                         source_body_sha256=digest(unit[0]), target_body_sha256=digest(native),
                         placed_sha256=digest(predicted), raw=raw, placed=p.compare(predicted, native, []),
                         relocations=fields, symbols=names, references=[s for _, s in unit[1]],
                         shifted_target_differences=changed))
        source.extend(unit[0])
        linked.extend(predicted)
        print(hex(a), raw["raw_equal_bytes"], "of", n, "direct,", len(fields), "fields, placed exact")
    check(sum(r["raw"]["raw_equal_bytes"] for r in rows) == 1360 and len(linked) == 1601, "total")
    # Check the remaining worker spawn sections as independent evidence without adding windows.
    peers = []
    for a in (0x15C94A0, 0x15CA2D0, 0x15CA0B0, 0x15CAED0, 0x15C9D40, 0x15CA570):
        native = image[a-bias:starts[a]-bias]
        hits = [k for k, u in units.items() if k.startswith(p.SPAWN) and len(u[0]) == len(native)
                and p.compare(u[0], native, all_fields(u))["relocation_qualified"]]
        check(len(hits) == (2 if a in (0x15CA0B0, 0x15CAED0) else 1), "peer spawn")
        peers.append(dict(start=hex(a), names=hits, compiler_sha256=digest(units[hits[0]][0])))
    print("Rejected 1354 literal flips, 61 omissions, 61 shifted targets and 3 TLS instruction flips")
    return bytes(source), bytes(linked), dict(target_sha256=p.TARGET, controls=controls,
                                              witnesses=witnesses, records=rows, peers=peers)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("build", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    with TemporaryDirectory() as tmp:
        units, release, controls = compile_units(args.build.resolve(), Path(tmp))
    data, linked, report = rebuild(units, release, controls)
    for name, raw in (("bodies.bin", data), ("placed.bin", linked),
                      ("records.json", json.dumps(report, indent=2, sort_keys=True).encode() + b"\n")):
        path = HERE / name
        if args.write:
            path.write_bytes(raw)
        check(path.read_bytes() == raw, name + " drift")
        print(digest(raw), name)


if __name__ == "__main__":
    main()

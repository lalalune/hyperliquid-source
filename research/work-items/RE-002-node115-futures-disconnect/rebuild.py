"""RE-002 #11389. Map, poll_next_unpin and bounded Receiver::drop for an empty payload."""
import argparse
from collections import defaultdict
from io import BytesIO
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
DROPS = HERE.parent / "RE-002-node115-tokio-worker-drops"
q = SimpleNamespace(**runpy.run_path(str(DROPS / "rebuild.py")))
p, check, digest = q.p, q.check, q.digest
MAP, POLL, DROP = 0x15D0080, 0x15D2020, 0x15E80D0
LENGTHS = {MAP: 209, POLL: 534, DROP: 709}
PEERS = {MAP: 0x16D7000, POLL: 0x2970140, DROP: 0x2A0F5F0}


def compile_inputs(root):
    # Self-contained probe. Neither the linked probe nor the capture is executed.
    subprocess.run(["cargo", "+1.95.0", "build", "--locked", "--offline", "-j1", "--release",
                    "--manifest-path", HERE / "Cargo.toml", "--target-dir", root / "target"], check=True)
    deps = root / "target/release/deps"
    rust = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Ccodegen-units=16",
            "-Coverflow-checks=yes", "-Csave-temps", "--out-dir", root, "-Ldependency=" + str(deps)]
    flags = []
    for name in ("futures_channel", "futures_util"):
        lib, = deps.glob("lib" + name + "-*.rlib")
        flags += ["--extern", f"{name}={lib}"]
    subprocess.run([*rust, "--crate-type=rlib", "--crate-name", "probe", *flags, HERE / "lib.rs"], check=True)
    subprocess.run([*rust, "--crate-name", "wake", "--extern", "probe=" + str(root / "libprobe.rlib"),
                    HERE / "main.rs", "-Clto=thin"], check=True)
    objects = {o: q.extract(o) for o in root.glob("wake.probe.*.rcgu.o")}
    raw = {}
    names = {}
    for a, key in [(MAP, "futures_util..future..future..map..Map"), (POLL, "15poll_next_unpin"),
                   (DROP, "futures_channel..mpsc..Receiver$LT$T$GT$$u20$as$u20$core..ops..drop..Drop")]:
        (obj, name, unit), = [(o, s, v) for o, units in objects.items() for s, v in units.items()
                           if key in s and len(v[0]) == LENGTHS[a]]
        raw[a] = unit
        names[a] = name
        if a == MAP:
            bc = obj.with_suffix(".thin-lto-after-pm.bc")
    check([s for _, s in raw[MAP][1]][:2] == [names[POLL], names[DROP]], "helper definitions")
    print("Rust ThinLTO", [len(raw[a][0]) for a in LENGTHS])
    output = root / "object.o"

    def lower(source, flags):
        subprocess.run([*q.LLC, *flags, "-o", output, source], check=True)
        return q.extract(output)[names[MAP]]

    standard = lower(bc, [])
    single = lower(bc, ["-misched=ilpmax"])
    check(standard == raw[MAP], "baseline llc")
    mir = root / "module.mir"
    subprocess.run([*q.LLC, "-misched=default", "-save-temp-labels", "-simplify-mir",
                    "-stop-after=machine-scheduler", "-o", mir, bc], check=True)
    # LLVM 23.1.5 writes a dangling pointer in one optional load !range, not a
    # metadata ID. Prove the parser failure before omitting only that annotation.
    resume = ["-start-before=machine-scheduler"]
    control = subprocess.run([*q.LLC, *resume, "-o", output, mir], stderr=subprocess.PIPE)
    error = b"expected metadata id after '!'"
    check(control.returncode and error in control.stderr, "MIR round-trip control")
    text = mir.read_text(encoding="utf-8")
    bad, = re.findall(r", !range <0x[0-9a-f]+>", text)
    line, = [s for s in text.splitlines() if bad in s]
    check(":: (load (s8)" in line, "dangling load metadata")
    mir.write_text(text.replace(bad, ""), encoding="utf-8")
    print("MIR reader:", error.decode(), "on one dangling !range. Omitted only this load annotation.")
    again = lower(mir, [*resume, "-misched=default"])
    twice = lower(mir, [*resume, "-misched=ilpmax"])
    check(again == standard, "MIR round-trip with default scheduler")
    check(twice[1] == standard[1], "unchanged compiler operands")
    return raw, names, single, twice


def resolve(redacted, starts, raw):
    elf = ELFFile(BytesIO(redacted))
    text = elf.get_section_by_name(".text")
    bias = text["sh_addr"]-text["sh_offset"]
    got = {a: d for a, t, d in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()) if t == 8}
    ro = elf.get_section_by_name(".rodata")
    base, data = ro["sh_addr"], ro.data()
    relro = elf.get_section_by_name(".data.rel.ro")
    rb, rd = relro["sh_addr"], relro.data()
    for a in LENGTHS:
        check(not any(redacted[a-bias:starts[a]-bias]), "held-out body")

    def code(a):
        check(a not in LENGTHS, "held-out read")
        return redacted[a-bias:starts[a]-bias]

    def field(a, pos, opcode="e8"):
        op = bytes.fromhex(opcode)
        buf = code(a)
        check(buf[pos-len(op):pos] == op, "witness opcode")
        return a+pos+4+q.bytes_at(buf, pos)

    def location(suffix, line, column):
        sites = []
        for k, v in got.items():
            if not rb <= k <= rb+len(rd)-24 or not base <= v < base+len(data):
                continue
            n, x, y = struct.unpack_from("<QII", rd, k-rb+8)
            if (x, y) != (line, column) or n > 1024:
                continue
            raw_path = data[v-base:v-base+n].rstrip(b"\0")
            if raw_path.endswith(b"/z_vendor/" + suffix.encode()):
                sites.append(k)
        check(sites, suffix)
        return sorted(sites)

    def copies(message):
        return [base+m.start() for m in re.finditer(re.escape(message), data)]

    peers = {}
    for a, sibling in PEERS.items():
        u = raw[a]
        check(p.compare(u[0], code(sibling), q.all_fields(u))["relocation_qualified"], "sibling")
        peers[a] = {f["offset"]: sibling+f["offset"]+4+q.bytes_at(code(sibling), f["offset"])
                    for f, _ in u[1]}

    initial = {a: row.copy() for a, row in peers.items()}
    other, poll, drop = peers[MAP], peers[POLL], peers[DROP]
    # Relocations for messages and Location objects repeat in module groups.
    # Test both a disjoint complete peer and local disjoint anchors before use.
    messages = copies(b"Map must not be polled after it returned " + bytes([96]) + b"Poll::Ready" + bytes([96]))
    stream = copies(b"polling StreamFuture twice")
    maps = location("futures-util/src/future/future/map.rs", 62, 17)
    expect = location("futures-util/src/stream/stream/into_future.rs", 84, 42)
    unwrap = location("futures-util/src/stream/stream/into_future.rs", 87, 41)
    groups = list(zip(messages, maps, stream, expect, unwrap, strict=True))
    check(len(groups) == 3 and all(row[4] == row[3]+24 for row in groups), "Map location copies")
    check(tuple(other[i] for i in (108, 115, 133, 140, 158)) in groups, "peer Map messages")
    local, = [g for g in groups if g[:2] == (field(0x15CF430, 105, "488d3d"), field(0x15CF430, 112, "488d15"))]
    check(local[2] == min(stream, key=lambda a: abs(a-local[0])) and
          local[3] == min(expect, key=lambda a: abs(a-local[1])) and
          local[4] == min(unwrap, key=lambda a: abs(a-local[1])), "Map proximity control")
    other.update(zip((108, 115, 133, 140, 158), local, strict=True))
    # These are the two symbol definitions from the same compiler module set.
    # Both placements must independently reproduce their complete FDEs.
    other.update({25: POLL, 66: DROP})
    check(other[92] == other[191] == poll[217] == poll[424] == drop[500] ==
          field(0x15BDE40, 50, "ff25") == field(0x15BDE40, 84, "ff15"), "bounded Arc slot")
    check(field(0x15BDE40, 20) == DROP, "separate receiver drop")
    sibling = 0x15E7B80
    pop, = {field(sibling, i) for i in (66, 116, 581)}
    mutex, = {field(sibling, i) for i in (1186, 1208)}
    poison, = {field(sibling, i) for i in (1223, 1311)}
    drop.update({63: pop, 116: pop, 648: mutex, 663: poison})
    for off, pos, op in [(539, 1044, "488d3d"), (546, 1051, "488d0d"),
                         (553, 1058, "4c8d05"), (578, 1083, "488d3d")]:
        drop[off] = field(sibling, pos, op)
    check(got[drop[546]] == poison and starts[poison]-poison == 82 and starts[mutex]-mutex == 85,
          "poison data table and mutex")
    qs = location("futures-channel/src/mpsc/queue.rs", 124, 17)
    mc = "futures-channel/src/mpsc/mod.rs"
    poison_locs = location(mc, 985, 29)
    parked = location(mc, 1087, 37)
    draining = location(mc, 1115, 70)
    queues = list(zip(qs, poison_locs, parked, draining, strict=True))
    check(len(queues) == 5, "queue copies")
    check((poll[86], field(PEERS[DROP], 553, "4c8d05"), poll[436],
           field(PEERS[DROP], 578, "488d3d")) in queues, "peer queue")
    active, = [g for g in queues if (g[0], g[1], g[3]) ==
               (field(pop, 197, "488d15"), drop[553], drop[578])]
    check(active[2] == min(parked, key=lambda a: abs(a-active[3])), "queue proximity control")
    poll[436] = active[2]
    poll[86] = poll[473] = drop[602] = active[0]
    poll[79] = poll[466] = drop[595] = field(pop, 190, "488d3d")
    check(location("futures-core/src/task/__internal/atomic_waker.rs", 311, 68) == [poll[449]], "waker")
    check(other[199] == poll[499] == drop[633] and poll[42] == drop[406] and
          other[126] == poll[97] == drop[613] and other[164] == poll[442] == drop[584], "shared slots")
    dyn = elf.get_section_by_name(".dynsym")
    for key, slot in [("sched_yield", poll[42]), ("syscall", drop[344])]:
        found = [e["r_offset"] for e in elf.get_section_by_name(".rela.dyn").iter_relocations()
                 if e["r_info_type"] == 6 and dyn.get_symbol(e["r_info_sym"]).name == key]
        check(found == [slot], "dynamic import")
    return peers, dict(sibling_inputs=initial, map_groups=groups, selected_map=local,
                       queue_groups=queues, selected_queue=active,
                       pop=pop, mutex=mutex, poison=poison)


PRIOR = {MAP: "aecea77ef4284ebeff126442142df89f4ab892c8da1a753c8924d5b25605b88e",
         POLL: "31c5eeb6dc788aa11b6c663bc38adb1c55f37f570acfee5fff98292a05291448",
         DROP: "89c4a5cfdd2b447d3eb30f15f15e189288e8e91262fae9d74233185db78105e3"}


def predict(redacted, starts, raw, units):
    refs, witnesses = resolve(redacted, starts, raw)
    plans = {}
    for a, unit in units.items():
        deps = {}
        resolved = []
        for f, name in unit[1]:
            dest = refs[a][f["offset"]]
            check(deps.setdefault(name, dest) == dest, "inconsistent binding")
            resolved.append(dict(symbol=name, offset=f["offset"], address=hex(dest)))
        predicted = q.place(unit, a, deps)
        changes = []
        for i in range(len(unit[1])):
            altered = q.place(unit, a, deps, i)
            diff = [j for j, (x, y) in enumerate(zip(predicted, altered)) if x != y]
            check(diff, "shifted binding")
            changes.append(diff)
        plans[a] = predicted, resolved, changes
    return plans, witnesses


def rebuild(raw, names, single, twice):
    check({a: digest(u[0]) for a, u in raw.items()} == PRIOR, "prior object bytes")
    image = (p.ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(digest(image) == p.TARGET, "node #115")
    text = ELFFile(BytesIO(image)).get_section_by_name(".text")
    bias = text["sh_addr"]-text["sh_offset"]
    _, frames, _ = p.fde_extents(image)
    starts = {f["start"]: f["end"] for f in frames if f["section"] == ".text"}
    redacted = bytearray(image)
    for a, n in LENGTHS.items():
        check(starts[a] == a+n, "FDE")
        redacted[a-bias:a-bias+n] = bytes(n)
    units = dict(raw)
    units[MAP] = twice
    plans, witnesses = predict(bytes(redacted), starts, raw, units)
    del redacted
    compiler, placed = bytearray(), bytearray()
    rows = []
    controls = []
    for label, unit, differences in (("rustc", raw[MAP], list(range(52, 62))),
                                     ("ilpmax", single, [107, 114, 132, 139])):
        report = p.compare(unit[0], image[MAP-bias:starts[MAP]-bias], q.all_fields(unit))
        check(report["non_relocation_difference_offsets"] == differences, "scheduler control")
        controls.append(dict(mode=label, sha256=digest(unit[0]), fields=q.all_fields(unit), comparison=report))
        print(label, "outside", differences)
    for a, n in LENGTHS.items():
        unit = units[a]
        native = image[a-bias:a-bias+n]
        predicted, resolved, changes = plans[a]
        fields = q.all_fields(unit)
        direct = p.compare(unit[0], native, fields)
        check(direct["relocation_qualified"] and predicted == native, "placement")
        p.verify_mutations(unit[0], native, fields)
        p.verify_mutations(predicted, native, [])
        rows.append(dict(start=a, end=a+n, source_offset=len(compiler), name=names[a],
                         source_body_sha256=digest(unit[0]), target_body_sha256=digest(native),
                         placed_sha256=digest(predicted), prior_sha256=PRIOR[a], raw=direct,
                         placed=p.compare(predicted, native, []), relocations=fields,
                         bindings=resolved, peer=hex(PEERS[a]), shifted_target_differences=changes))
        compiler.extend(unit[0])
        placed.extend(predicted)
        print(hex(a), "raw", direct["raw_equal_bytes"], "of", n, "fields", len(fields), "placed exact")
    check(len(placed) == 1452 and sum(len(r["relocations"]) for r in rows) == 56, "totals")
    print("Rejected 1228 raw and 1452 placed literal flips, 56 omitted fields and 56 shifted targets")
    return bytes(compiler), bytes(placed), dict(target_sha256=p.TARGET, controls=controls,
                                               witnesses=witnesses, records=rows)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    with TemporaryDirectory() as tmp:
        inputs = compile_inputs(Path(tmp))
    raw, placed, report = rebuild(*inputs)
    for name, data in (("bodies.bin", raw), ("placed.bin", placed),
                       ("controls.bin", inputs[0][MAP][0] + inputs[2][0]),
                       ("records.json", json.dumps(report, indent=2, sort_keys=True).encode() + b"\n")):
        path = HERE / name
        if args.write:
            path.write_bytes(data)
        check(path.read_bytes() == data, name + " drift")
        print(digest(data), name)


if __name__ == "__main__":
    main()

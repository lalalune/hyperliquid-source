"""RE-002 #11389. Disjoint bounded channel cleanups, polls, queue helpers and release."""
import argparse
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
SRC = HERE.parent / "RE-002-node115-futures-disconnect"
HSE = HERE.parent / "RE-002-i3929-harness-same-extent-census"
q = SimpleNamespace(**runpy.run_path(str(HERE.parent / "RE-002-node115-tokio-worker-drops/rebuild.py")))
p, check, digest = q.p, q.check, q.digest
MAP, ARC = 0x16D7000, 0x15C2DB0
POPS = (0x15B63A0, 0x17095E0, 0x2B93B20, 0x2E686C0, 0x2E99240)
QUEUES = (0x2E699C0, 0x2E9A0C0)
CLEANUPS = (0x14706A0, 0x15AB420, 0x15BDE40, 0x15DD3A0, 0x15F3940, 0x16A6270,
            0x16B8DA0, 0x16DD150, 0x16F3260, 0x1732290, 0x2AAF1C0)
LENGTHS = {**dict.fromkeys(CLEANUPS, 102), **dict.fromkeys(POPS, 264), **dict.fromkeys(QUEUES, 135),
           ARC: 275, MAP: 209, 0x2970140: 534, 0x2A0F5F0: 709, 0x1709290: 537, 0x1714B80: 712}


def compile_fresh(build, root):
    check(digest((build / "harness/Cargo.lock").read_bytes()) ==
          "46f3a0b453e2e1c3cfffc28d50585cb8a8a05bae8252c4e56529fe02e68291c3", "P01 lock")
    worker = build / "target/release/deps"
    jem, = sorted(worker.glob("libtikv_jemallocator-*.rlib"))
    subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--release", "-j1",
                    "--manifest-path", SRC / "Cargo.toml", "--target-dir", root / "target"], check=True)
    deps = root / "target/release/deps"
    rust = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Ccodegen-units=16",
            "-Coverflow-checks=yes", "-Csave-temps", "-Ldependency=" + str(deps)]
    ext = []
    for name in ("futures_channel", "futures_util"):
        lib, = sorted(deps.glob("lib" + name + "-*.rlib"))
        ext += ["--extern", f"{name}={lib}"]
    subprocess.run([*rust, "--crate-type=rlib", "--crate-name", "probe", "--out-dir", root, *ext, SRC / "lib.rs"], check=True)
    methods = {}
    for label, extra in (("system", []), ("jem", ["-Ldependency=" + str(worker),
                                                   "--extern", "tikv_jemallocator=" + str(jem)])):
        source = SRC if label == "system" else HERE
        out = root / label
        out.mkdir()
        subprocess.run([*rust, "--crate-name", "wake", *extra, "--extern", "probe=" + str(root / "libprobe.rlib"),
                        source / "main.rs", "-Clto=thin", "--out-dir", out], check=True)
        choices = {}
        for obj in sorted(out.glob("wake.probe.*.rcgu.o")):
            choices.update(q.extract(obj))
        check(choices, "probe modules")
        methods[label] = choices
    wanted = {102: "futures_util..future..future", 135: "mpsc..queue..Queue", 209: "map..Map",
              212: "ArcInner", 264: "8pop_spin", 275: "9drop_slow", 534: "15poll_next_unpin",
              709: "mpsc..Receiver"}
    selected, controls = {}, {}
    for n, pattern in wanted.items():
        (symbol, unit), = [(s, u) for s, u in methods["jem"].items() if pattern in s and len(u[0]) == n]
        before = methods["system"][symbol][0]
        check(len(before) == {135: 121, 212: 198, 264: 250, 275: 247}.get(n, n), "allocator control")
        controls[n] = dict(symbol=symbol, system_bytes=len(before), system_sha256=digest(before),
                           jem_sha256=digest(unit[0]))
        selected[n] = unit
    print("System and jemallocator:", [(controls[n]["system_bytes"], n) for n in wanted])
    return selected, controls


def load_variants(units, controls):
    census = (HSE / "census.json").read_bytes()
    pool = (HSE / "bodies.bin").read_bytes()
    check(digest(census) == "a0f9ec4bf74ba8482d995cf1cd2d9c840e880ed7c52bfc872291e463311321cf"
          and digest(pool) == "01766d1b81aa41e9eef0f90ca444834740834f6f6b18c74a5d14c208c6b86ae3",
          "earlier compiler pool")
    entries = json.loads(census)["records"]
    for a, n in ((0x1709290, 537), (0x1714B80, 712)):
        r, = [r for r in entries if r["start"] == a and r["source_build"] == "hft2"]
        fields = r["relocations"]
        offset = r["source_offset"]
        data = pool[offset:offset+n]
        check(digest(data) == r["source_body_sha256"] and r["bytes"] == n, "archived section")
        fresh = units[n-3][1]
        refs = []
        for f, (old, name) in zip(fields, fresh, strict=True):
            check(f == dict(old, offset=old["offset"]+(3 if old["offset"] >= (217 if n == 537 else 500) else 0)),
                  "variant operand")
            refs.append((f, name))
        units[n] = data, refs
        controls[n] = dict(symbol=r["source_symbol"], archived_offset=offset, archived_sha256=digest(data))
    print("HFT2 archived controls: 537 and 712 bytes")


def resolve(redacted, starts, units):
    elf = ELFFile(BytesIO(redacted))
    text = elf.get_section_by_name(".text")
    bias = text["sh_addr"]-text["sh_offset"]
    got = {a: d for a, t, d in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()) if t == 8}
    ro = elf.get_section_by_name(".rodata")
    base, data = ro["sh_addr"], ro.data()
    relro = elf.get_section_by_name(".data.rel.ro")
    rb, rd = relro["sh_addr"], relro.data()
    for a in LENGTHS:
        check(not any(redacted[a-bias:starts[a]-bias]), "redaction")

    def code(a):
        check(a not in LENGTHS, "held-out read")
        return redacted[a-bias:starts[a]-bias]

    def field(a, pos, opcode="e8"):
        buf = code(a)
        op = bytes.fromhex(opcode)
        check(buf[pos-len(op):pos] == op, "witness instruction")
        return a+pos+4+q.bytes_at(buf, pos)

    def agree(a, offsets, op="e8"):
        value, = {field(a, i, op) for i in offsets}
        return value

    def occurrences(raw):
        return [base+m.start() for m in re.finditer(re.escape(raw), data)]

    def locations(suffix, line, col):
        hits = []
        for k, v in got.items():
            if not rb <= k <= rb+len(rd)-24 or not base <= v < base+len(data):
                continue
            n, x, y = struct.unpack_from("<QII", rd, k-rb+8)
            if (x, y) == (line, col) and n < 1024 and data[v-base:v-base+n].rstrip(b"\0").endswith(
                    b"/z_vendor/" + suffix.encode()):
                hits.append(k)
        return sorted(hits)

    def context(a, size):
        unit = units[size]
        check(p.compare(unit[0], code(a), q.all_fields(unit))["relocation_qualified"], "disjoint context")
        return [a+f["offset"]+4+q.bytes_at(code(a), f["offset"]) for f, s in unit[1]]

    # Disjoint plain release, poll and receiver. Common slots are the same across modules.
    frees, again, task, last, unwind, panic = context(0x15D9BC0, 212)
    check(frees == again == last and got[frees] in starts, "allocator")
    poll, drop = context(0x15D2020, 534), context(0x15E80D0, 709)
    channel = field(0x15E8CD0, 244, "ff15")
    check(got[channel] == ARC and channel == poll[4] == poll[5] == drop[9], "channel release")
    check(task == drop[3] == drop[22] and unwind == drop[19] == poll[13] and
          panic == drop[24] == drop[25], "common helper slots")
    receivers = [field(0x146C260, 23), field(0x16A3B00, 23), field(0x2A9BCC0, 32)]
    check([starts[a]-a for a in receivers] == [709, 712, 709] and receivers[1:] ==
          [0x1714B80, 0x2A0F5F0], "disjoint receiver anchors")
    bindings = {}
    for a in CLEANUPS:
        distances = sorted((abs(a-b), b) for b in receivers)
        check(distances[0][0] < distances[1][0], "receiver tie")
        bindings[a] = [distances[0][1], channel, channel, unwind, panic]
    bindings[ARC] = [frees, frees, task, frees, frees, frees, unwind, panic]

    # Independent receiver paths identify the five queue copies. These data
    # objects occur in groups in both .rodata and .data.rel.ro.
    queue = "futures-channel/src/mpsc/queue.rs"
    mpsc = "futures-channel/src/mpsc/mod.rs"
    first = b"assertion failed: (*tail).value.is_none()"
    second = b"assertion failed: (*next).value.is_some()"
    groups = list(zip(occurrences(first+second), locations(queue, 123, 17), locations(queue, 124, 17),
                      locations(mpsc, 985, 29), locations(mpsc, 1087, 37), locations(mpsc, 1115, 70), strict=True))
    check(len(groups) == 5 and all(g[1]+24 == g[2] for g in groups), "queue groups")
    anchors = [(0x15E7B80, [66, 116, 581], [288, 761], 1058),
               (0x1714E50, [64, 100, 597], [277, 784], 1124),
               (0x2A0EB50, [66, 116, 581], [288, 761], 1058),
               (0x2E696E0, [61, 100], [277, 711], 595),
               (0x2E99DE0, [61, 100], [277, 711], 595)]
    variants = []
    for i, (parent, calls, slots, pos) in enumerate(anchors):
        pop = agree(parent, calls)
        slot = agree(parent, slots, "ff15")
        loc = field(parent, pos, "4c8d05")
        g, = [g for g in groups if g[3] == loc]
        check(pop == POPS[i] and g == groups[i] and starts[got[slot]] == got[slot]+107, "queue group anchor")
        variants.append(dict(receiver=parent, pop=pop, slot=slot, chosen=g))
        bindings[pop] = [poll[0], slot, frees, g[0], g[1], poll[3], g[0]+len(first), g[2], poll[3],
                         frees, slot, unwind, panic]
    check(groups[0][0] == field(0x15B64B0, 188, "488d3d") and
          groups[1][0] == field(0x1714E50, 1149, "488d3d") and
          groups[2][0] == field(0x2B938C0, 188, "488d3d"), "queue strings")
    check(groups[0][4] == poll[6] and groups[0][5] == drop[14], "park/drain order")
    for a in QUEUES:
        peer = min(variants, key=lambda v: abs(a-v["receiver"]))
        check(abs(peer["receiver"]-a) < 0x1000, "queue drop peer")
        bindings[a] = [frees, peer["slot"], frees, unwind]

    for i, pa, da, ms, ps, po in [(1, 0x1709290, 0x1714B80, [1302, 1364], [1405, 1470], 1110),
                                   (2, 0x2970140, 0x2A0F5F0, [1186, 1208], [1223, 1311], 1044)]:
        g = groups[i]
        witness = variants[i]["receiver"]
        mutex, poison = agree(witness, ms), agree(witness, ps)
        values = poll.copy()
        values[1] = values[10] = g[0]+len(first)
        values[2] = values[11] = g[2]
        values[6] = g[4]
        bindings[pa] = values
        values = drop.copy()
        values[0] = values[2] = POPS[i]
        values[10] = field(witness, po, "488d3d")
        values[11] = field(witness, po+7, "488d0d")
        check(got[values[11]] == poison, "poison vtable")
        values[12], values[14] = g[3], g[5]
        values[16], values[17] = g[0]+len(first), g[2]
        values[20], values[21] = mutex, poison
        bindings[da] = values

    # The Map peer has different store order but identical call and data operand positions.
    roles = []
    for f, s in units[209][1]:
        n = f["offset"]
        roles.append(0x15D0080+n+4+q.bytes_at(code(0x15D0080), n))
    check(roles[:3] == [0x15D2020, 0x15E80D0, channel] and roles[-2:] == [unwind, panic], "Map peer")
    fmt = b"Map must not be polled after it returned " + bytes([96]) + b"Poll::Ready" + bytes([96])
    stream = "futures-util/src/stream/stream/into_future.rs"
    maps = list(zip(occurrences(fmt), locations("futures-util/src/future/future/map.rs", 62, 17),
                    occurrences(b"polling StreamFuture twice"), locations(stream, 84, 42),
                    locations(stream, 87, 41), strict=True))
    check(len(maps) == 3 and tuple(roles[i] for i in [3, 4, 6, 7, 9]) in maps, "Map data groups")
    anchored, = [row for row in maps if row[:2] == (field(0x16D69D0, 164, "488d3d"),
                                                    field(0x16D69D0, 171, "488d15"))]
    roles[:2] = [0x1709290, 0x1714B80]
    for i, value in zip([3, 4, 6, 7, 9], anchored, strict=True):
        roles[i] = value
    bindings[MAP] = roles
    return bindings, dict(receivers=receivers, queues=variants, maps=maps, selected_map=anchored,
                          bounded_arc=channel, release_task=task, allocator=frees, unwind=unwind, panic=panic)


def predict(redacted, starts, units):
    bindings, proof = resolve(redacted, starts, units)
    plans = {}
    for a, n in sorted(LENGTHS.items()):
        unit = units[n]
        deps, sites = {}, []
        for (f, sym), value in zip(unit[1], bindings[a], strict=True):
            check(deps.setdefault(sym, value) == value, "conflicting helper inputs")
            sites.append(dict(symbol=sym, offset=f["offset"], value=hex(value)))
        expected = q.place(unit, a, deps)
        changes = []
        for i in range(len(sites)):
            mutated = q.place(unit, a, deps, i)
            diff = [j for j, (x, y) in enumerate(zip(expected, mutated)) if x != y]
            check(diff, "shifted binding")
            changes.append(diff)
        plans[a] = expected, sites, changes
    return plans, proof


def rebuild(units, controls):
    load_variants(units, controls)
    image = (p.ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(digest(image) == p.TARGET, "node #115")
    text = ELFFile(BytesIO(image)).get_section_by_name(".text")
    bias = text["sh_addr"]-text["sh_offset"]
    _, frames, _ = p.fde_extents(image)
    starts = {f["start"]: f["end"] for f in frames if f["section"] == ".text"}
    redacted = bytearray(image)
    for a, n in LENGTHS.items():
        check(starts[a] == a+n, "FDE extent")
        redacted[a-bias:a-bias+n] = bytes(n)
    plans, proof = predict(bytes(redacted), starts, units)
    del redacted

    prior = (HERE / "prior.json").read_bytes()
    check(digest(prior) == "ed5aae32c5046ddf3ec97e2c48909adaf680aae3b25d56dd74692c7aabbdded9", "prior entries")
    old = json.loads(prior)
    compiler, placed, rows = bytearray(), bytearray(), []
    for a, n in sorted(LENGTHS.items()):
        before = old[str(a)]["source"]
        check(before["encoding"] == "binary" and before.get("length", n) == n, "prior extent")
        with (p.ROOT / before["path"]).open("rb") as pool:
            pool.seek(before["offset"])
            existing = pool.read(n)
        check(digest(existing) == before["body_sha256"], "prior bytes")
        native = image[a-bias:a-bias+n]
        unit, fields = units[n], q.all_fields(units[n])
        expected, sites, changes = plans[a]
        previous = p.compare(existing, native, [])
        direct = p.compare(unit[0], native, fields)
        check(direct["relocation_qualified"] and expected == native and not previous["raw_equal"], "placement")
        p.verify_mutations(unit[0], native, fields)
        p.verify_mutations(expected, native, [])
        rows.append(dict(id=old[str(a)]["id"], start=a, end=a+n, source_offset=len(compiler),
                         source_body_sha256=digest(unit[0]), target_body_sha256=digest(native),
                         placed_sha256=digest(expected), prior=previous, raw=direct,
                         placed=p.compare(expected, native, []), relocations=fields, bindings=sites,
                         shifted_target_differences=changes))
        compiler.extend(unit[0])
        placed.extend(expected)
        print(hex(a), "previous", previous["raw_equal_bytes"], "compiler", direct["raw_equal_bytes"],
              "of", n, "fields", len(fields), "exact")
    check(len(rows) == 24 and len(placed) == 5688 and sum(len(r["relocations"]) for r in rows) == 234, "totals")
    for k in ("prior", "raw", "placed"):
        print(k, sum(r[k]["raw_equal_bytes"] for r in rows), "of", len(placed))
    print("Rejected 4752 raw and 5688 placed literal flips, 234 omitted fields and 234 shifted targets")
    return bytes(compiler), bytes(placed), dict(target_sha256=p.TARGET, controls=controls,
                                               witnesses=proof, records=rows)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("build", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    with TemporaryDirectory() as tmp:
        units, controls = compile_fresh(args.build.resolve(), Path(tmp))
    raw, placed, report = rebuild(units, controls)
    for name, data in (("bodies.bin", raw), ("placed.bin", placed),
                       ("records.json", json.dumps(report, indent=2, sort_keys=True).encode() + b"\n")):
        path = HERE / name
        if args.write:
            path.write_bytes(data)
        check(path.read_bytes() == data, name + " drift")
        print(digest(data), name)


if __name__ == "__main__":
    main()

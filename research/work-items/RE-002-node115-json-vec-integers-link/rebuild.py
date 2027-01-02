"""Link serde_json vector-backed integer writers in Linux x86-64 node #115."""
import argparse
from collections import defaultdict
import json
import mmap
import os
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
L = runpy.run_path(str(HERE.parent / "RE-002-node115-clap-alloc-roles-link/rebuild.py"))
TARGET, digest, require, symbol, relocations = [L[k] for k in
    ("TARGET", "digest", "require", "symbol", "relocations")]
P = runpy.run_path(str(HERE.parent / "RE-002-node115-clap-randomstate-tls-link/rebuild.py"))
check_registry, link = (P[k] for k in ("check_registry", "link"))
PROBE = (
    ("probe.toml", "Cargo.toml", "8528753a85979dc63258630a6f8c35b0edadd5bceb773aa5f61b6ed1e5664242"),
    ("probe.lock", "Cargo.lock", "eb3931e68932e4c5da2aca6b6a25f0a32508aedbe0192f7ec3840fe9661c04d4"),
    ("probe.rs", "src/main.rs", "02e07f70b48ac0497484fb2359d9f4a9c5e55ba79b6c4241dc207aeb4af58dd2"),
)


def build(base, out):
    path = out / "probe"
    (path / "src").mkdir(parents=True, exist_ok=True)
    for name, remote, _ in PROBE:
        (path / remote).write_bytes((HERE / name).read_bytes())
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
                    "--target", "x86_64-unknown-linux-gnu", "--manifest-path", path / "Cargo.toml",
                    "--target-dir", out], env=dict(os.environ, RUSTFLAGS="-C save-temps"), check=True)
    return out / "x86_64-unknown-linux-gnu/release/deps"


def generate(base, directory, image):
    require(digest(image) == TARGET, "node #115 target")
    prior = runpy.run_path(str(base / "RE-001-node115-l1map-pairs/rebuild.py"))
    frames = {r["start"]: r for r in prior["PREV"]["fde_extents"](image)[1] if r["section"] == ".text"}
    seeds = {r["start"]: r for r in json.loads((HERE / "windows.json").read_bytes())}
    links = prior["PREV"]["relative_relocations"](image)
    by_size = defaultdict(list)
    for v, fr in frames.items():
        if all(fr["end"] <= t or v >= t+r["length"] for t, r in seeds.items()):
            by_size[fr["end"]-v].append(v)

    def at(v, size):
        require(all(v+size <= t or v >= t+r["length"] for t, r in seeds.items()),
                "measured interval in placement")
        return prior["read_va"](image, v, size)

    def unit(root, pattern):
        path, = sorted(root.glob(pattern))
        return prior["NAME"]["Object"](path.read_bytes())

    units = {"vec": unit(directory, "node115_json_value_bytes-*.node115_json_value_bytes.*-cgu.0.rcgu.o")}
    def method(obj, i):
        s, = [s for s in obj.syms if s[1] == 2 and s[2] == i]
        return s

    evidence = []
    sites = defaultdict(list)

    def section(name):
        start, = struct.unpack_from("<Q", image, 40)
        stride, count, strings = struct.unpack_from("<HHH", image, 58)
        secs = [struct.unpack_from("<IIQQQQIIQQ", image, start+i*stride) for i in range(count)]
        names = image[secs[strings][4]:secs[strings][4]+secs[strings][5]]
        s, = [s for s in secs if names[s[0]:].split(b"\0", 1)[0] == name]
        return s[3], image[s[4]:s[4]+s[5]]

    ro, data = section(b".rodata")
    got, got_data = section(b".got")

    def slot(q):
        x, = [p for p, dest in links.items() if dest == q and got <= p < got+len(got_data)]
        return x

    obj = units["vec"]
    require(sorted(r["length"] for r in seeds.values()) == [434]*7+[474]*4, "writer sizes")
    decimal = obj.section(33)
    require(decimal == "".join(f"{i:02}" for i in range(100)).encode(), "complete decimal table")
    tables = []
    offset = data.find(decimal)
    while offset >= 0:
        tables.append(ro+offset)
        offset = data.find(decimal, offset+1)
    require(len(tables) == 34, "decimal copies")

    def descriptor(o, i):
        (offset, k, add, ref), = o.rels(i)
        payload = o.section(i)
        n, line, col = struct.unpack_from("<QII", payload, 8)
        blob = o.section(ref[2])[ref[3]+add:ref[3]+add+n]
        require((offset, k) == (0, 1) and len(payload) == 24 and len(blob) == n, "descriptor layout")
        return blob, (line, col)

    path, large = descriptor(obj, 35)
    require(large == (224, 1) and path.endswith(b"/itoa-1.0.11/src/lib.rs"), "itoa Location")
    ending = b"/z_vendor/itoa/src/lib.rs"
    require(data.count(ending) == 1, "one vendored path suffix")
    end = ro+data.index(ending)+len(ending)
    locations = defaultdict(list)
    rel, relo = section(b".data.rel.ro")
    for q, ptr in sorted(links.items()):
        if not end-512 <= ptr < end or not rel <= q <= rel+len(relo)-24:
            continue
        length, line, column = struct.unpack("<QII", at(q+8, 16))
        if length+ptr == end and at(ptr, length).endswith(ending):
            locations[line, column].append(q)
    require(len(locations[large]) == 28, "u64 Locations")
    dynsym, dynstr = (section(x)[1] for x in (b".dynsym", b".dynstr"))
    copies = []
    for loc, info, ad in struct.iter_unpack("<QQq", section(b".rela.dyn")[1]):
        if (info & 0xffffffff) == 6 and not ad and got <= loc < got+len(got_data):
            i, = struct.unpack_from("<I", dynsym, (info >> 32)*24)
            if dynstr[i:].split(b"\0", 1)[0] == b"memcpy":
                copies.append(loc)
    memcpy, = copies

    # Include every same-size reserve helper in the earlier independent
    # collection placement. Recover its address from the existing ID.
    helpers = base / "RE-002-node115-sort-reverse-link"
    helper_log = (helpers / "linked-comparison.json").read_bytes()
    helper_code = (helpers / "linked-code.bin").read_bytes()
    require(digest(helper_log) == "699c0ed6ea106af21ce44a4e4443af048fc151647d97914fe4c481d0ee2f73a1"
            and digest(helper_code) == "e7924cb6c81f438c09550fff3e2aa2b10900c26d7186162ac3900592c6d6d8ca",
            "collection helper evidence")
    reserves = {}
    reserve_name, = {n for p, k, a, n in relocations(obj, method(obj, 14)) if k == 4 and "do_reserve_and_handle" in n}
    require("do_reserve_and_handle" in reserve_name, "reserve role")
    for row in json.loads(helper_log)["records"]:
        if row["source_symbol"].split("17h")[0] != reserve_name.split("17h")[0]:
            continue
        v, i = int(row["id"].rsplit("-", 1)[1], 16), row["offset"]
        b = helper_code[i:i+row["length"]]
        require(len(b) == 142 == frames[v]["end"]-v and digest(b) == row["sha256"]
                and b == at(v, len(b)), "prior reserve helper")
        reserves[v] = row["sha256"]
    require(len(reserves) == 34, "reserve aliases")


    signed = (base / "RE-002-node115-itoa-link/linked-code.bin").read_bytes()
    require(digest(signed) == "4de367634d33ec29543984713fbb07e0d598cc6805b95368e04d9acb7e64b96f",
            "signed itoa evidence")
    i64, = [v for v in by_size[366] if at(v, 366) == signed[348:714]]
    decoded = {}

    def insns(v):
        if v not in decoded:
            b = at(v, frames[v]["end"]-v)
            evidence.append(dict(start=v, length=len(b), sha256=digest(b), credited=False))
            decoded[v] = {i.address-v: i for i in prior["MD"].disasm(b, v)}
        return decoded[v]

    def rip(v, p, mnemonic="lea"):
        op = insns(v)[p]
        require(op.mnemonic == mnemonic and "rip" in op.op_str and op.disp_size == 4, "RIP-relative field")
        return op.address+op.size+op.disp

    sub, add = [rip(i64, p, "call") for p in (347, 360)]
    require(sub != add and links[sub] in by_size[25] and links[add] in by_size[25]
            and rip(i64, 340) == rip(i64, 353) and rip(i64, 340) in locations[large], "panic slots")

    def nearest(q, options, limit):
        delta, match = min((abs(t-q), t) for t in options)
        require(delta <= limit and sum(abs(t-q) == delta for t in options) == 1,
                "unique local placement "+hex(q)+" delta "+str(delta))
        return match

    # Decode nearby functions to identify the three independent linker
    # inputs. Each row names a data site, a Location site and a reserve user.
    peers = {}
    for v, x, y, reserve_user in (
        (0x159b710, 194, 201, 0x159b710),
        (0x2eac0b0, 254, 261, 0x2eac0b0),
        (0x2ee21c0, 534, 1061, 0x2ee21c0),
        (0x2f1c7c0, 137, 144, 0x2f1c7c0),
        (0x37bf120, 180, 187, 0x37be950),
        (0x41d5560, 250, 899, 0x41d5560),
        (0x43ce420, 1259, 1266, 0x43ce100),
        (0x45050e0, None, 558, 0x45016b0),
        (0x4670e90, 48, 428, 0x4670e90),
        (0x51327d0, 32, 711, 0x51327d0),
    ):
        where = rip(v, y)
        position = nearest(where, locations[large], 2048)
        source, record = (0x51322d0 if v == 0x51327d0 else v), None
        if x is not None:
            pointer = rip(source, x)
        else:
            # This function references two adjacent Locations. Anchor
            # rodata by the preceding relocated non-path string instead.
            require(rip(v, 573) == where+24 == position+48, "adjacent Locations")
            record = max(t for t, q in links.items() if position-512 <= t < position and ro <= q < ro+len(data)
                         and 0 < (n := struct.unpack("<Q", at(t+8, 8))[0]) < 24
                         and b"/" not in at(q, n))
            pointer = links[record]
            require(position-record <= 512, "preceding string")
        table = nearest(pointer, tables, 6144)
        calls = [(p, op.operands[0].imm) for p, op in insns(reserve_user).items()
                 if op.mnemonic == "call" and op.bytes[0] == 0xe8 and op.operands[0].imm in reserves]
        reserve, = {q for p, q in calls}
        peers[v] = dict(source=source, offsets=[x, y], nearest_record=record, pointer=pointer,
                        position_anchor=where, position=position, table=table,
                        reserve=reserve, reserve_user=reserve_user, reserve_calls=calls)
    placements = {}
    for v in seeds:
        w = nearest(v, peers, 16384)
        require(abs(v-peers[w]["reserve_user"]) <= 16384, "local reserve")
        placements[v] = w
    require(set(placements.values()) == set(peers), "all peer groups used")

    def resolve(v, o, field, r):
        p, k, a, n = field
        require(a == -4, "PC addend")
        candidate = peers[placements[v]]
        if k == 9:
            if n == "memcpy":
                return memcpy, "GLOB_DAT"
            if "panic_const_sub_overflow" in n:
                return sub, "subtraction panic"
            require("panic_const_add_overflow" in n, "addition panic")
            return add, "addition panic"
        if k == 4:
            require(n == reserve_name, "vector reserve")
            return candidate["reserve"], "neighboring reserve"
        require(k == 2 and r[2] in (33, 35), "integer data")
        if r[2] == 33:
            return candidate["table"], "nearest decimal table"
        return candidate["position"], "nearest itoa Location"

    methods, groups, kinds, aliases = {}, [], {}, defaultdict(list)
    choices = defaultdict(set)
    choices[2].update(tables)
    choices[2].update(locations[large])
    choices[4].update(reserves)
    for v, seed in seeds.items():
        t = units[seed["unit"]]
        s = method(t, seed["section"])
        original = t.symbol_bytes(s)
        require(seed["source_symbol"] == s[0] and digest(original) == seed["source"]["body_sha256"] and
                len(original) == seed["length"] == frames[v]["end"]-v, "source and FDE extent")
        fields = relocations(t, s)
        slots = []
        for field, (_, _, _, ref) in zip(fields, t.rels(s[2]), strict=True):
            q, kind = resolve(v, t, field, ref)
            p, k, a, n = field
            slots.append(q)
            choices[k].add(q)
            kinds[v, p] = kind
        methods[v] = t, s, original, fields, slots, link(v, original, fields, slots)
        for name, o in sorted(units.items()):
            for candidate in o.syms:
                if candidate[1] == 2 and candidate[2] and candidate[4] == len(original) and o.symbol_bytes(candidate) == original:
                    require(relocations(o, candidate) == fields, "compiler fields")
                    aliases[v].append(dict(unit=name, section=candidate[2], symbol=candidate[0],
                                           same_fields=relocations(o, candidate) == fields))
    require(sorted(len(x) for x in aliases.values()) == [1]*11, "source alias counts")
    records = []
    linked, sources = bytearray(), bytearray()
    for v, (t, s, original, fields, slots, code) in sorted(methods.items()):
        target = prior["read_va"](image, v, len(code))
        require(code == target and prior["read_va"](image, v+1, len(code)) != code, "raw body "+hex(v))

        def wrong(data):
            diff = sum(a != b for a, b in zip(data, target))
            require(diff and len(data) == len(target), "negative control")
            return diff

        refs, controls = [], []
        for i, (p, k, a, n) in enumerate(fields):
            changed = slots.copy()
            changed[i] += 8
            controls.append(wrong(link(v, original, fields, changed)))
            alts = sorted(choices[k]-{slots[i]})
            failures = []
            for q in alts:
                changed[i] = q
                failures.append(wrong(link(v, original, fields, changed)))
            groups.append(dict(kind=k, name=n, address=slots[i],
                               sites=[(t, j) for t, j, x in sites[k, n] if x == slots[i]]))
            refs.append(dict(method=kinds[v, p], index=len(groups)-1, alternatives=alts,
                             wrong_alias_mismatches=failures))
        for i in range(len(original)):
            changed = bytearray(original)
            changed[i] ^= 1
            try:
                trial = link(v, changed, fields, slots)
            except ValueError as err:
                require(str(err) in ("compiler relocation", "compiler TLS instruction"), "nonzero source operand")
            else:
                require(wrong(trial) == 1, "source corruption")
        row = seeds[v]
        require(row["source"]["offset"] == len(sources), "source interval")
        records.append(dict(id=row["id"], start=v, length=len(code), end=v+len(code), source_symbol=s[0],
                            dependency=row["dependency"], source_sha256=digest(original), sha256=digest(code),
                            offset=len(linked), source_offset=len(sources), fields=fields, bindings=slots,
                            references=refs, before_raw_equal_bytes=sum(a == b for a, b in zip(original, target)),
                            wrong_per_reference=controls, wrong_binding_mismatches=sum(controls),
                            source_corruptions=len(original), section=s[2], source_candidates=len(aliases[v]),
                            unwind=prior["profile"](image, frames[v], t, s, links),
                            new=row["new"], start_evidence=dict(
                                method="two integer wrapper sections and external data",
                                fde_end=frames[v]["end"], alignment_remainder=v % 16)))
        linked.extend(code)
        sources.extend(original)
    proof = dict(compiler_candidates=aliases, placements=placements, witnesses=peers, reserves=reserves,
                 memcpy=memcpy, subtraction=sub, addition=add, signed=i64, decimal_tables=tables,
                 decimal_sha256=digest(decimal), locations=locations[large], compiler_length=len(path))
    report = dict(target_sha256=TARGET, target="node115", source_sha256=digest(sources),
                  linked_sha256=digest(linked), bytes=len(linked), probe=PROBE,
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records), records=records,
                  reference_groups=groups, witnesses=evidence, aliases={},
                  placement_evidence=proof)
    return {"source-code.bin": sources, "linked-code.bin": linked,
            "linked-comparison.json": (json.dumps(report, indent=2)+"\n").encode()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    paths = parser.add_mutually_exclusive_group()
    paths.add_argument("--objects", type=Path)
    paths.add_argument("--build-dir", type=Path)
    parser.add_argument("--evidence-root", type=Path, default=HERE.parent)
    parser.add_argument("--registry", type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    base = args.evidence_root.resolve()
    for name, _, sha in PROBE:
        require(digest((HERE / name).read_bytes()) == sha, "locked probe")
    target = base.parents[1] / "artifacts/node/115/hl-node"
    with tempfile.TemporaryDirectory() as tmp, target.open("rb") as fh:
        directory = args.objects or build(base, (args.build_dir or Path(tmp)).resolve())
        with mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as image:
            outputs = generate(base, directory.resolve(), image)
    check_registry(args.registry or base.parent / "byte-windows.json",
                   json.loads(outputs["linked-comparison.json"])["records"])
    for name, data in outputs.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, name + " differs")
        print(digest(data), name)


if __name__ == "__main__":
    main()

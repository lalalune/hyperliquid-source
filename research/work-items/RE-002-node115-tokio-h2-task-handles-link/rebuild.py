"""Resolve Tokio slow join-handle drops and shutdowns."""
from hashlib import sha256
import argparse
import io
import json
from pathlib import Path
import re
import struct
import subprocess

from elftools.elf.elffile import ELFFile


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(data):
    return sha256(data).hexdigest()


def checked(path, expected):
    data = path.read_bytes()
    require(digest(data) == expected, str(path))
    return data


def apply(raw, va, fields):
    image = bytearray(raw)
    for p, k, _, dst, add in fields:
        require(not any(image[p:p+4]), "operand")
        struct.pack_into("<i", image, p, dst+add if k == 23 else dst+add-va-p)
    return bytes(image)


def pc(code, va, p):
    return va+p+4+struct.unpack_from("<i", code, p)[0]


BASE = "research/work-items/"
H2 = BASE+"RE-002-i3929-http-h2-hyper-tls-census/"
PINS = {
    H2+"bodies.bin": "6f04ad87d502d202d4d65b22274b4fd73e9bd9cef1221cb4a4a6bf51925f3115",
    H2+"census.json": "c4bf59fa426e98b4fca326025eb0c74034412519d3342631cb106dc991f2dd10",
}
WINDOWS = "e3b7c493a099c0cf5600f5f21ea7d473040311eb62330a8b8980fccadca540a6"


def rebuild(args):
    node = ROOT/"artifacts/node/115/hl-node"
    data = checked(node, TARGET)
    elf = ELFFile(io.BytesIO(data))
    text, eh = [elf.get_section_by_name(n) for n in (".text", ".eh_frame")]
    base = text["sh_addr"]-text["sh_offset"]
    frames = {}
    pattern = re.compile(rb"^([a-f0-9]+) +[a-f0-9]+ +[a-f0-9]+ FDE .*pc=([a-f0-9]+)\.\.([a-f0-9]+)")
    with subprocess.Popen(["readelf", "--debug-dump=frames", node], stdout=subprocess.PIPE) as child:
        for line in child.stdout:
            found = pattern.search(line)
            if not found:
                continue
            offset, a, b = (int(x, 16) for x in found.groups())
            if text["sh_addr"] <= a < b <= text["sh_addr"]+text["sh_size"]:
                require(a not in frames, "duplicate FDE")
                frames[a] = b, eh["sh_offset"]+offset
        require(child.wait() == 0, "readelf")

    def read(addr):
        return data[addr-base:frames[addr][0]-base]

    ledger = json.loads(checked(args.registry, WINDOWS))
    old = {r["start"]: r for r in ledger["windows"] if r["target"] == "node115"}
    files = {}
    for key, value in PINS.items():
        blob = checked(args.input_root/key, value)
        files[key] = json.loads(blob) if key.endswith(".json") else bytes.fromhex(blob.decode()) if key.endswith(".hex") else blob

    def payload(src, n):
        raw = files[src["path"]][src["offset"]:src["offset"]+n]
        require(len(raw) == n and digest(raw) == src["body_sha256"], "prior source")
        return raw

    def lookup(ref):
        obj = files[ref["path"]]
        for key in ref["pointer"]:
            obj = obj[key]
        return obj

    syms = elf.get_section_by_name(".dynsym")
    dynamic, got = {}, {}
    for r in elf.get_section_by_name(".rela.dyn").iter_relocations():
        if r["r_info_type"] == 8:
            dynamic[r["r_offset"]] = r["r_addend"]
        if r["r_info_type"] == 6:
            key = syms.get_symbol(r["r_info_sym"]).name
            got.setdefault(key, []).append(r["r_offset"])
    ro = elf.get_section_by_name(".rodata")
    start, literals = ro["sh_addr"], ro.data()


    target_fdes = files[H2+"census.json"]["records"]
    jobs = {target_fdes[i]["start"]: (H2, i)
            for i in [*range(2, 8), *range(14, 20), *range(31, 37), *range(43, 49), 92]}
    held = set(jobs)

    def ref(u, p):
        require(u not in held, "held-out source")
        return pc(read(u), u, p)

    def resolve(slot):
        u = dynamic[slot]
        if u in held:
            return u
        if len(read(u)) == 5 and read(u)[0] == 0xe9:
            return ref(u, 1)
        return u
    # Each task table contains poll, slow join-handle drop, a paired
    # 58-byte release method and shutdown at slots 0, 4, 5 and 6.
    def tables_for(slot, methods):
        return {p-slot for p, v in dynamic.items() if v in frames
                and (v in methods or (v not in held and frames[v][0]-v == 5 and resolve(p) in methods))}

    tables = sorted(tables_for(48, {u for u, (_, i) in jobs.items() if "8shutdown" in target_fdes[i]["source_symbol"]}))
    require(len(tables) == 13, "shutdown vtables")
    reference = resolve(tables[-1]+32)
    require(reference == 0x2e8dea0 and reference not in held, "separate join-handle drop")
    shared = [ref(reference, p) for p in (161, 168, 179)]
    secondary = [ref(reference, p) for p in (206, 213, 224)]
    require(shared[2] == secondary[2], "diagnostics")
    unwind, begin, end = [ref(reference, p) for p in (240, 249, 256)]
    free = ref(reference, 345)
    require(ref(reference, 397) == free and ref(reference, 405) == unwind, "cleanup")
    tls = struct.unpack_from("<i", read(reference), 272)[0]
    require(tls+8 == struct.unpack_from("<i", read(reference), 283)[0], "thread locals")
    # Each disjoint poll has repeated task cleanup, a unique release
    # method and a paired helper. Positions follow its full FDE length.
    anchors = {997: (455, 482, 521, 563, 571), 1016: (483, 507, 549, 588, 596),
               1046: (462, 498, 540, 597, 605), 1063: (497, 527, 584, 626, 634),
               1062: (478, 514, 556, 613, 621), 1079: (513, 543, 600, 642, 650),
               1003: (413, 443, 491, 541, 549)}
    roles, groups = {}, []
    for table in tables:
        poll, drop, release, shutdown = [resolve(table+k) for k in (0, 32, 40, 48)]
        require(shutdown in held and poll not in held and release not in held, "independent poll")
        require(len(read(release)) == 58 and [ref(release, p) for p in (36, 43, 54)] == shared, "release")
        dealloc, task, first, second, pair = [ref(poll, p) for p in anchors[len(read(poll))]]
        require(first == second == task and all(x in frames for x in (dealloc, task, pair)), "poll family")
        if drop in held:
            roles[drop] = [task, *shared, dealloc, *secondary, unwind, begin, end, tls, tls, free, free, unwind]
        else:
            require(drop == reference and dealloc == ref(drop, 187) and task == ref(drop, 94), "peer")
        roles[shutdown] = [task, task, pair, dealloc, *shared, begin, end, tls, tls]
        groups.append([table, poll, drop, release, shutdown, dealloc, task, pair])
    require(set(roles) == held, "coverage")
    options = {v: group for group in [shared[:2]+secondary[:2], [free, unwind, shared[2], begin, end],
                                       [tls, tls-8, tls+16]] for v in group}
    for col in (5, 6, 7):
        others = sorted({g[col] for g in groups})
        options.update({v: others for v in others})
    uses = dict(groups=groups, shared=shared, secondary=secondary)
    packed, records, alternatives = bytearray(), [], []
    for va in sorted(held):
        row = old[va]
        end, fde = frames[va]
        require(row["end"] == end, "extent")
        prior = payload(row["source"], end-va)
        group, index = jobs[va]
        table = group+"census.json"
        orig = files[table]["records"][index]
        require(orig["start"] == va and orig["end"] == end and
                "7harness20Harness" in orig["source_symbol"], "source")
        raw = files[group+"bodies.bin"][orig["source_offset"]:orig["source_offset"]+end-va]
        require(digest(raw) == orig["source_body_sha256"], "raw digest")
        refs = orig["relocations"]
        fields = [[r["offset"], r["kind"], None, dest, r["addend"]]
                  for r, dest in zip(refs, roles[va], strict=True)]
        pending = {x["offset"] for x in lookup(row["relocations"])}
        placed = [field for field in fields if field[0] not in pending]
        require(apply(raw, va, placed) == prior, "prior placements")
        require(not placed and row["relocations"]["pointer"] == ["records", index, "relocations"], "lineage")
        name = orig["source_symbol"]
        image = apply(raw, va, fields)
        target = read(va)
        require(image == target and digest(image) == row["target_body_sha256"], "unmasked "+hex(va))
        controls = []
        for i, (p, k, _, dest, a) in enumerate(fields):
            trial = [r.copy() for r in fields]
            trial[i][3] += 8
            wrong = apply(raw, va, trial)
            require(wrong != target, "shift")
            controls.append([p, digest(wrong), sum(x != y for x, y in zip(wrong, image))])
            for other in options.get(dest, []):
                if other == dest:
                    continue
                trial[i][3] = other
                wrong = apply(raw, va, trial)
                require(wrong != target, "alternate")
                alternatives.append([va, p, other, digest(wrong), sum(x != y for x, y in zip(wrong, image))])
        build = dict(fields=fields, symbol=name, controls=controls, control_offset=controls[0][0],
                     control_sha256=controls[0][1])
        build.update(source=dict(path=group+"bodies.bin", offset=orig["source_offset"], encoding="binary",
                                 body_sha256=digest(raw)),
                     relocations=dict(path=table, pointer=["records", index, "relocations"]))
        item = dict(start=va, end=end, length=len(raw), fde=fde, builds=[build], sha256=digest(image),
                    offset=len(packed), unlinked_sha256=digest(raw),
                    before_raw_equal_bytes=sum(a == b for a, b in zip(raw, image)),
                    previous_equal_bytes=sum(a == b for a, b in zip(prior, image)),
                    id=row["id"], status="upgrade", prior_sha256=digest(prior),
                    component=row["component"], dependency=row["dependency"])
        if placed:
            item.update(prior_fields=placed, prior_source=row["source"])
        records.append(item)
        packed.extend(image)
    report = dict(target_sha256=TARGET, registry_sha256=WINDOWS, pins=PINS, records=records,
                  uses=uses, alternatives=alternatives, code_bytes=len(packed), code_sha256=digest(packed))
    return {"linked-code.bin": packed,
            "linked-comparison.json": (json.dumps(report, separators=(",", ":"))+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", type=Path, required=True)
    parser.add_argument("--input-root", type=Path, default=Path("."))
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for path, content in rebuild(args).items():
        if args.output_dir:
            (args.output_dir/path).write_bytes(content)
        else:
            require((HERE/path).read_bytes() == content, "changed "+path)
        print(digest(content), path)

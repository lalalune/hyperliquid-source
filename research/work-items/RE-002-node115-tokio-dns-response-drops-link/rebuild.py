"""Resolve Tokio DNS and related Hyper cleanup methods."""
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
        struct.pack_into("<i", image, p, dst+add-va-p)
    return bytes(image)


def pc(code, va, p):
    return va+p+4+struct.unpack_from("<i", code, p)[0]


BASE = "research/work-items/"
WAVE = BASE+"RE-002-node115-thinlto-wave2-census/"
EXT = BASE+"RE-002-node115-thinlto-external-slots-link/"
PINS = {
    WAVE+"bodies.bin": "466f4a702c5536e88dda7fba08939243acb75ff0df66313f7ff84dbebb7983cf",
    WAVE+"census.json": "0051c4f37b083ab59bf51d1e5ba9fd0e430c565a67ee8c6a9226cf99415f8afc",
    EXT+"linked-code.bin": "c5c6a286fc3986fe0bcd1b4c12646a603a7099b5b8bf33955bb92a252474ee43",
    EXT+"linked-comparison.json": "ebfa03a959d9bf31eb5b3004c84bdbec13d8de3650bcf5c1a914fb238b24de51",
}
WINDOWS = "96dfe3606ca62ea4962b784e4812200adeb31e4777ca4884f72d1f2d759c8229"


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


    jobs = {u: (WAVE, j) for u, j in [(0x2e89430, 472), (0x2e8a6a0, 477), (0x2e8a9b0, 478),
                                       (0x2e8eef0, 480), (0x2e8f050, 481), (0x2e91bd0, 486)]}
    held = set(jobs)
    def ref(u, p):
        require(u not in held, "held-out source")
        return pc(read(u), u, p)

    def exact(u):
        require(u not in held and digest(read(u)) == old[u]["target_body_sha256"]
                == old[u]["source"]["body_sha256"], "helper "+hex(u))
        return u

    def relative(addr):
        exact(addr)
        hit, = [p for p, v in dynamic.items() if v == addr]
        return hit


    free, panic = [relative(a) for a in (0x635de30, 0x1680cab)]
    arc, = {ref(0x146c650, 181), ref(0x146c7d0, 342), ref(0x2e8d930, 54)}
    arc_slots = sorted(p for p, v in dynamic.items() if v == 0x5ce8580)
    require(len(arc_slots) == 3 and arc in arc_slots, "Arc slots")
    unwind = ref(exact(0x2e8f350), 202)
    require(ref(0x2e8e7b0, 709) == 0x2e8f050 and ref(0x2e91e20, 11) ==
            ref(0x2e93300, 566) == 0x2e91bd0, "callers")
    require([dynamic[ref(0x146cf90, p)] for p in (215, 128)] == [0x2e8a6a0, 0x2e8a9b0], "Arc pair")
    cells = [0x2e89790, 0x2e895b0]
    require(ref(cells[0], 48) == ref(cells[1], 147) and
            [len(read(u)) for u in cells] == [246, 222], "shared cell cleanup")
    require(all("unsafe_cell" in old[u]["label"] for u in cells), "cell family")
    on_error = exact(0x2e8a020)
    require([ref(on_error, p) for p in (67, 118, 126)] == [free, free, unwind], "cell error")
    io_error, = {ref(u, p) for u, p in [(0x2e8eb60, 71), (0x2e8eb60, 124),
                                        (0x2e916d0, 116), (0x2e916d0, 142)]}
    require("io..error..Error" in old[exact(io_error)]["label"], "IO")
    dns, = {ref(u, p) for u, p in [(0x2e8eff0, 16), (0x2e91590, 154), (0x2e8f020, 43)]}
    require(ref(dns, 137) == io_error and ref(0x2e8f020, 33) == free, "DNS")
    header, = {ref(u, 47) for u in [0x2e763d0, 0x2e878e0, 0x2e89be0, 0x2e94ab0]}
    table = exact(ref(0x2e87890, 13))
    groups = {75: [], 111: [], 205: [], 694: []}
    for u, (end, _) in sorted(frames.items()):
        if u in held or not 0x2e80000 <= u < 0x2ea0000:
            continue
        n = end-u
        if n == 75 and [ref(u, p) for p in (13, 36, 63, 71)] == [table, free, free, unwind]:
            groups[n].append(u)
        if n == 111 and [ref(u, p) for p in (54, 93, 101, 107)] == [arc, arc, unwind, panic]:
            groups[n].append(u)
        if n == 205 and [ref(u, p) for p in (102, 187, 195, 201)] == [free, free, unwind, panic]:
            groups[n].append(u)
        if n == 694 and ref(u, 284) == ref(0x2e91b70, 8):
            groups[n].append(u)

    def closest(n, anchor):
        require(len(groups[n]) >= 2, "family")
        return min(groups[n], key=lambda u: abs(u-anchor))

    trailer = exact(closest(111, 0x2e8f050))
    extra = exact(closest(205, 0x2e91bd0))
    payload_drop, table_drop = [closest(n, 0x2e91bd0) for n in (694, 75)]
    require("Trailer" in old[trailer]["label"] and "ExtraValue" in old[extra]["label"], "roles")
    roles = {
        0x2e89430: [free]*4+[unwind, on_error, unwind, panic],
        0x2e8a6a0: [cells[0], free, cells[0], free, unwind, panic],
        0x2e8a9b0: [cells[1], free, cells[1], free, unwind, panic],
        0x2e8eef0: [free, io_error],
        0x2e8f050: [arc, free, dns, arc, 0x2e8f020, panic, trailer, panic, arc, unwind, panic],
        0x2e91bd0: [free, free, free, header, free, free, table, free, payload_drop, free, free, unwind,
                    free, free, extra, panic, free, table_drop, payload_drop, unwind, panic, panic, panic]}
    options = {v: group for group in [cells+[on_error, io_error, dns, 0x2e8f020, 0x2e8eff0],
                                       arc_slots+[free, panic], [header, table], *groups.values()] for v in group}
    uses = dict(cells=cells, error=on_error, dns=dns, io_error=io_error, groups=groups,
                trailer=trailer, extra=extra, payload=payload_drop, table_drop=table_drop)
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
                ("drop_in_place" in orig["symbol"] or "9drop_slow" in orig["symbol"]), "source")
        raw = files[group+"bodies.bin"][orig["source_offset"]:orig["source_offset"]+end-va]
        require(digest(raw) == orig["source_body_sha256"], "raw digest")
        refs = orig["relocations"]
        fields = [[r["offset"], r["kind"], None, dest, r["addend"]]
                  for r, dest in zip(refs, roles[va], strict=True)]
        pending = {x["offset"] for x in lookup(row["relocations"])}
        placed = [field for field in fields if field[0] not in pending]
        require(apply(raw, va, placed) == prior, "prior placements")
        pos = row["relocations"]["pointer"][1]
        ext = files[EXT+"linked-comparison.json"]["records"][pos]
        require(ext["wave"] == "wave2" and ext["index"] == index and ext["start"] == va
                and ext["placed"] == [f[0] for f in placed], "wave lineage")
        name = orig["symbol"]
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

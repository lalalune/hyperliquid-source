"""Resolve six remaining Wave 4 Arc drop methods."""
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
WAVE = BASE+"RE-002-node115-thinlto-wave4-census/"
EXT = BASE+"RE-002-node115-thinlto-external-slots-link/"
PINS = {
    WAVE+"bodies.bin": "2c1b3154a658b8c0714ff25b8cdcb61c2d884e5d325396919cedf9dbd2924b16",
    WAVE+"census.json": "e10d28380eb8adb98bd7f5b9acea5d0927ba357445c71b61eba431e7995c7ba4",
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


    jobs = {u: (WAVE, j) for u, j in [(0x15c3300, 111), (0x2e6f0d0, 552), (0x2e6f210, 554),
                                       (0x2e8a600, 564), (0x2e8a7e0, 565), (0x5a8d860, 1112)]}
    held = set(jobs)
    def ref(u, p):
        require(u not in held, "held-out source")
        return pc(read(u), u, p)

    unwind, panic = [ref(0x2e8d930, p) for p in (101, 107)]
    free = ref(0x2e8f350, 104)
    require(dynamic[free] == 0x635de30 and dynamic[panic] == 0x1680cab and
            unwind == ref(0x2e8f350, 202), "common cleanup")
    callers = [0x2e02360, 0x2e6df30, 0x2ab0e90, 0x2e87080, 0x1470ef0, 0x2e023f0]
    for u, caller, p, q in zip(sorted(held), callers, [57, 90, 307, 90, 307, 57],
                               [114, 124, 641, 124, 641, 114], strict=True):
        require(dynamic[ref(caller, p)] == dynamic[ref(caller, q)] == u, "Arc callers")
    families = {135: [], 231: [], 370: [], 411: []}
    for u, (end, _) in sorted(frames.items()):
        if u in held:
            continue
        n = end-u
        if n == 135 and [ref(u, p) for p in (20, 123, 131)] == [free, free, unwind]:
            families[n].append(u)
        if n == 231 and [ref(u, p) for p in (42, 221, 227)] == [free, unwind, panic]:
            families[n].append(u)
        if n in (370, 411) and [ref(u, p) for p in (197, n-10, n-4)] == [free, unwind, panic]:
            families[n].append(u)
    queues, vectors, cell_a, cell_b = families.values()
    require([len(g) for g in families.values()] == [2, 2, 1, 1], "helper sets")
    cells = cell_b+cell_a
    require(all("vec..Vec" in old[u]["label"] for u in vectors) and
            all("mpsc..queue" in old[u]["label"] for u in queues), "vector and queue drops")
    results = [ref(0x2e68d80, 68), ref(0x2e99580, 68)]
    require(results == [ref(0x2e67d70, 155), ref(0x2e988f0, 155)], "Bytes result drops")
    slots = [ref(0x2ab0e90, 272), ref(0x146cf10, 21)]
    queue_slots = [ref(u, 27) for u in queues]
    require([dynamic[s] for s in slots] == [dynamic[s] for s in queue_slots] and
            all(a != b for a, b in zip(slots, queue_slots, strict=True)), "aliased Arc slots")
    roles = {}
    for i, va in enumerate([0x15c3300, 0x5a8d860]):
        roles[va] = [vectors[i], free, free, free, free, unwind]
    for i, va in enumerate([0x2e6f0d0, 0x2e8a600]):
        roles[va] = [cells[i], free, cells[i], free, unwind, panic]
    for i, va in enumerate([0x2e6f210, 0x2e8a7e0]):
        roles[va] = [free, results[i], free, slots[i], free, free, free, queues[i], free, unwind, panic]
    options = {v: group for group in [vectors+cells+queues+results, [free, panic]+slots+queue_slots]
               for v in group}
    uses = dict(callers=callers, families=families, results=results, slots=slots, queue_slots=queue_slots)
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
                "9drop_slow" in orig["symbol"], "source")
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
        require(ext["wave"] == "wave4" and ext["index"] == index and ext["start"] == va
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

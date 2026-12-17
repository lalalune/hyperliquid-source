"""Resolve two runtime drops and two Tokio task queue drops."""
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
VENDOR = BASE+"RE-002-node115-vendor-census/"
OVF = BASE+"RE-002-node115-vendor-overflow-census/"
WAVE = BASE+"RE-002-node115-thinlto-wave4-census/"
EXT = BASE+"RE-002-node115-thinlto-external-slots-link/"
CONST = BASE+"RE-002-node115-thinlto-constant-references/"
PINS = {
    VENDOR+"bodies.bin": "44ebbe7b8ba45093ba63061bbb02101bd894c46ca818a00d378e0177e9bbb80c",
    VENDOR+"census.json": "cf08908c4648115c71f5e323737047eb7ee0f0e5dc1a80ba7e33d9ec88c66f94",
    OVF+"bodies.bin": "59c58ba0bf04da5933ec78d92ec862395f7a39fafc81bf18527be74b86278986",
    OVF+"census.json": "2efba3065019b95e3dcea353d1312c2bd3daaea58cd527f6ee199dcd6f0cbd50",
    WAVE+"bodies.bin": "2c1b3154a658b8c0714ff25b8cdcb61c2d884e5d325396919cedf9dbd2924b16",
    WAVE+"census.json": "e10d28380eb8adb98bd7f5b9acea5d0927ba357445c71b61eba431e7995c7ba4",
    EXT+"linked-code.bin": "c5c6a286fc3986fe0bcd1b4c12646a603a7099b5b8bf33955bb92a252474ee43",
    EXT+"linked-comparison.json": "ebfa03a959d9bf31eb5b3004c84bdbec13d8de3650bcf5c1a914fb238b24de51",
    CONST+"linked-code.bin": "5492493a43deba55a00817f69427ad5ba000debb5c67cf932a4ac934cab77aab",
    CONST+"linked-comparison.json": "125cde0266eaad95914fa30e2f192850e18cea2e7c6220fb9b06714ce0980af3",
}
WINDOWS = "28b2349eacc3bb7e6a586f3d73f4754e32847bf55dc3407606ceae54dd29a47f"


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


    jobs = {0x15de880: (VENDOR, 6662), 0x2ab7090: (OVF, 104),
            0x152ff10: (WAVE, 62), 0x24fca30: (WAVE, 414)}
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

    def nearest(va, choices):
        ordered = sorted((abs(dst-va), dst) for dst in choices)
        require(len(ordered) == 1 or ordered[0][0] != ordered[1][0], "distance tie")
        return ordered[0][1]

    def similar(anchor, offsets):
        original = read(exact(anchor))

        def normalized(code):
            out = bytearray(code)
            for p in offsets:
                out[p:p+4] = bytes(4)
            return out

        match = normalized(original)
        return sorted(u for u, (v, _) in frames.items() if u not in held and v-u == len(original)
                      and normalized(read(u)) == match)

    unwind = ref(exact(0x5cef850), 126)
    panic = relative(0x1680cab)
    runtime = relative(0x5cf2c40)
    arc_a, arc_b = relative(0x5ce8da0), relative(0x5ce86d0)
    handles = [u for u in similar(0x15de520, [23, 38])
               if u in old and old[u]["target_body_sha256"] == old[u]["source"]["body_sha256"]
               and [ref(u, p) for p in (23, 38)] == [arc_a, arc_b]]
    pools = sorted(u for u, r in old.items() if "BlockingPool" in r["label"] and r["end"]-u == 268)
    cores = sorted(u for u, r in old.items() if "current_thread..Core" in r["label"] and r["end"]-u == 143)
    cell, = [u for u, r in old.items() if "util..atomic_cell..AtomicCell" in r["label"] and r["end"]-u == 156]
    roles = {}
    pairs = []
    for va in (0x15de880, 0x2ab7090):
        pool = nearest(va, pools)
        core = cell if jobs[va][0] == OVF else nearest(va, cores)
        left = max(u for u in handles if u < va)
        right = min(u for u in handles if u > va)
        require(va < right < pool and right-va < va-left, "neighboring handles")
        pairs.extend([left, right])
        roles[va] = [runtime, core, arc_a, arc_b, pool, core, left, pool, unwind, panic]
    for x, y, witness in [(0x15df090, 0x15df190, pairs[1]), (0x2abbe70, 0x2abc7e0, pairs[3])]:
        require(ref(x, 104) == ref(y, 102) == witness, "other handle")

    cleanup = similar(0x5ce0da0, [82, 89, 100, 141, 154, 160])
    queue = exact(0x5ce1980)
    require(ref(queue, 365) == exact(0x5ce0da0) and ref(queue, 317) == ref(queue, 349)
            == ref(0x5ce0da0, 141), "scheduler cleanup")
    message, location, abort = [ref(queue, p) for p in (146, 153, 164)]
    require([message, location, abort] == [ref(queue, p) for p in (262, 269, 280)], "panic pair")
    tasks = []
    for drop in cleanup:
        require([ref(drop, p) for p in (82, 89, 100, 154, 160)]
                == [message, location, abort, unwind, panic], "cleanup references")
        tasks.append(exact(ref(drop, 141)))
    for va in (0x152ff10, 0x24fca30):
        drop = nearest(va, cleanup)
        task = ref(drop, 141)
        roles[va] = [message, location, abort]*2 + [task, panic, task, drop, unwind, panic, panic]

    witnesses = dict(handles=pairs, cores=cores+[cell], pools=pools, tasks=tasks, cleanup=cleanup)
    groups = list(witnesses.values()) + [[arc_a, arc_b, runtime, panic, abort], [message, location, unwind]]
    options = {x: group for group in groups for x in group}
    packed, records, alternatives = bytearray(), [], []
    for va in sorted(held):
        row = old[va]
        end, fde = frames[va]
        require(row["end"] == end, "extent")
        prior = payload(row["source"], end-va)
        group, index = jobs[va]
        table = group+"census.json"
        orig = files[table]["records"][index]
        require(orig["start"] == va and orig["end"] == end and orig["crate"] in ("alloc", "tokio"), "source")
        raw = files[group+"bodies.bin"][orig["source_offset"]:orig["source_offset"]+end-va]
        require(digest(raw) == orig["source_body_sha256"], "raw digest")
        refs = orig["relocations"]
        fields = [[r["offset"], r["kind"], None, dest, r["addend"]]
                  for r, dest in zip(refs, roles[va], strict=True)]
        pending = {x["offset"] for x in lookup(row["relocations"])}
        placed = [field for field in fields if field[0] not in pending]
        require(apply(raw, va, placed) == prior, "prior placements")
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
            ext_index = {0x152ff10: 909, 0x24fca30: 1134}[va]
            ext = files[EXT+"linked-comparison.json"]["records"][ext_index]
            const = files[CONST+"linked-comparison.json"]["records"][row["relocations"]["pointer"][1]]
            require(ext["wave"] == const["wave"] == "wave4" and ext["index"] == const["index"] == index
                    and ext["record"] == const["record"] and ext["start"] == const["start"] == va,
                    "wave lineage")
            earlier = dict(path=EXT+"linked-code.bin", offset=ext["source_offset"], encoding="binary",
                           length=end-va, body_sha256=ext["source_body_sha256"])
            first = [f for f in placed if f[0] in ext["placed"]]
            require(digest(raw) == ext["unlinked_sha256"] and const["prior_sha256"] == earlier["body_sha256"]
                    and apply(raw, va, first) == payload(earlier, end-va), "external references")
            require([(f[0], f[3]) for f in placed if f not in first]
                    == [(r["offset"], r["va"]) for r in const["fields"]], "constants")
            item.update(external_source=earlier, external_fields=first)
        records.append(item)
        packed.extend(image)
    report = dict(target_sha256=TARGET, registry_sha256=WINDOWS, pins=PINS, records=records,
                  witnesses=witnesses, alternatives=alternatives, code_bytes=len(packed), code_sha256=digest(packed))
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

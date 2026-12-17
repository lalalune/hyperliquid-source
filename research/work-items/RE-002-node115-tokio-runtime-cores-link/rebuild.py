"""Resolve twelve Wave 20 Tokio runtime drops."""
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
WAVE = BASE+"RE-001-node115-wave20-unattributed-a-census/"
VENDOR = BASE+"RE-002-node115-wave20-vendored-deps-census/"
PEER = BASE+"RE-002-node115-collections-peer-relocations/"
PINS = {
    WAVE+"bodies.bin": "db9ebd7711abad9c7a9fed562fdd2d6c6c1da21f1216b539ea5dffdeec4a1d97",
    WAVE+"windows.json": "619b4d31f347dcf1c2eec7cf4cfd1478f7367eadd3825bac584ff05c97a91dd0",
    VENDOR+"bodies.bin": "e4d4dc2bc70dd47cc01283f32ac684519a072aa4beafbde343725d65b01dda0e",
    VENDOR+"windows.json": "9d547a0cecce39ab862f714ae5c1b4f3a8974c3b7f6fa48206091e9c6fc6540f",
    PEER+"placed.bin": "69e5f4e0dd353b431347154f9c854c753c94b1e9e3584a5c4e167eb1efb369b2",
    PEER+"rejected.bin": "4f7f7d074c65d771a9d03dd4adc891958194ad6b39ccf6daae5523ca8e85627a",
    PEER+"comparison.json": "6d9ade9d378fb4931366fb9277ce05154a7aed10bb938474cd2c68cfa0baf626",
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


    jobs = {0x15deec0: (WAVE, 299), 0x15df3c0: (WAVE, 301), 0x15dfca0: (WAVE, 303),
            0x15e0a30: (WAVE, 307), 0x243a180: (WAVE, 877), 0x243ab00: (WAVE, 883),
            0x26b56d0: (WAVE, 1058), 0x26eae20: (VENDOR, 141), 0x29f2270: (WAVE, 1145),
            0x29f48d0: (WAVE, 1156), 0x2abda90: (WAVE, 1246), 0x2ac6f60: (WAVE, 1264)}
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

    pool = exact(0x5cf8640)
    unwind = ref(exact(0x5cef850), 126)
    free = relative(0x635de30)
    panic = relative(0x1680cab)
    pool_arc, channel = relative(0x5ce8b70), relative(0x5ce84d0)
    shutdown = exact(0x5cf3fe0)
    tail = exact((frames[0x15deec0][0]+15) & ~15)
    require("BlockingPool" in old[pool]["label"] and frames[tail][0]-tail == 190, "pool cleanup")
    require(ref(pool, 250) == (frames[pool][0]+15) & ~15, "adjacent")
    roles = {0x15deec0: [shutdown, pool_arc, channel, channel, panic, pool_arc, tail, unwind, panic]}
    require([ref(pool, p) for p in (14, 32, 172, 209, 217, 238, 258, 264)]
            == roles[0x15deec0][:6]+[unwind, panic], "pool placements")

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

    guard = relative(0x5ce4c40)
    tls = relative(0x5cf1960)
    local = exact(0x5ce1f50)
    arc_a, arc_b = relative(0x5ce8da0), relative(0x5ce86d0)
    optional = [u for u in similar(0x5cdd440, [29, 44])
                if [ref(u, p) for p in (29, 44)] == [arc_a, arc_b]]
    guards = [u for u in similar(0x5cdd3c0, [14, 22, 65, 90, 109, 117, 123])
              if [ref(u, p) for p in (14, 22, 65, 90, 117, 123)] == [tls, local, arc_a, arc_b, unwind, panic]
              and ref(u, 109) in optional]
    for va in (0x15df3c0, 0x2abda90):
        enter = nearest(va, guards)
        handle = ref(enter, 109)
        roles[va] = [guard, tls, local, arc_a, arc_b, handle, panic, enter, unwind, panic]

    first, second = relative(0x5ce9190), relative(0x5ce8560)
    close, = got["close"]
    weak = [u for u in similar(0x5ce8560, [25]) if ref(u, 25) == free]
    drivers = sorted(u for u in held if "driver..Driver" in old[u]["label"])
    require(len(drivers) == 4, "driver roles")
    expanded, = [u for u, (v, _) in frames.items() if u not in held and v-u == 205
                 and [ref(u, p) for p in (58, 80, 90, 119, 160, 193, 201)]
                 == [first, free, close, second, free, free, unwind]]
    for va in drivers:
        roles[va] = [first, free, close, second, free, nearest(va, weak), unwind]
    drivers.append(expanded)

    queues = sorted(u for u, r in old.items() if r["end"]-u == 389 and "vec_deque..VecDeque" in r["label"])
    require(len(queues) == 4, "queue family")
    for va in sorted(held-set(roles)):
        require("current_thread..Core" in old[va]["label"] or "AtomicCell" in old[va]["label"], "core")
        driver = nearest(va, drivers)
        roles[va] = [nearest(va, queues), free, driver, free, free, driver, free, unwind, panic]

    witnesses = dict(guards=guards, optional=optional, drivers=drivers, weak=weak, queues=queues)
    groups = [guards, optional, weak, drivers, queues, [pool_arc, channel], [arc_a, arc_b], [first, second],
              [free, panic, close, guard, tls], [shutdown, local, unwind], [tail, ref(pool, 250)]]
    options = {x: group for group in groups for x in group}
    packed, records, alternatives = bytearray(), [], []
    for va in sorted(held):
        row = old[va]
        end, fde = frames[va]
        require(row["end"] == end, "extent")
        prior = payload(row["source"], end-va)
        group, index = jobs[va]
        table = group+"windows.json"
        orig = files[table]["records"][index]
        require(orig["start"] == va and orig["end"] == end and orig["id"] == row["id"], "source")
        raw = files[group+"bodies.bin"][orig["source_offset"]:orig["source_offset"]+end-va]
        require(digest(raw) == orig["source_body_sha256"], "raw digest")
        refs = orig["relocations"]
        fields = [[r["offset"], r["kind"], None, dest, r["addend"]]
                  for r, dest in zip(refs, roles[va], strict=True)]
        pending = {x["offset"] for x in lookup(row["relocations"])}
        placed = [field for field in fields if field[0] not in pending]
        require(apply(raw, va, placed) == prior, "prior placements")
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
            index = row["relocations"]["pointer"][1]
            peer = files[PEER+"comparison.json"]["records"][index]
            q = peer["rejected_offset"]
            rejected = files[PEER+"rejected.bin"][q:q+len(raw)]
            require(peer["start"] == va and peer["id"] == row["id"] and peer["unlinked_sha256"] == digest(raw)
                    and digest(rejected) == peer["trial_sha256"] and rejected != image
                    and [j for j in range(len(raw)) if rejected[j] != image[j]] == peer["trial_difference_offsets"],
                    "rejected peer")
            item["peer_rejection"] = dict(path=PEER+"rejected.bin", offset=q, length=len(raw),
                                          body_sha256=digest(rejected))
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

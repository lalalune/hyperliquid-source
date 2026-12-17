"""Resolve eleven Wave 20 Tokio TCP and scheduler cleanups."""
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
PEER = BASE+"RE-002-node115-collections-peer-relocations/"
PINS = {
    WAVE+"bodies.bin": "db9ebd7711abad9c7a9fed562fdd2d6c6c1da21f1216b539ea5dffdeec4a1d97",
    WAVE+"windows.json": "619b4d31f347dcf1c2eec7cf4cfd1478f7367eadd3825bac584ff05c97a91dd0",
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


    jobs = {va: (WAVE, row) for va, row in [
        (0x15a9510, 205), (0x15a9670, 206), (0x15bb3e0, 245), (0x15deb40, 296), (0x16f1690, 556),
        (0x1730360, 631), (0x174d3d0, 662), (0x174d580, 663), (0x2a9cee0, 1184), (0x2a9d820, 1185),
        (0x2ab8830, 1236)]}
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

    def matches(length, refs):
        return sorted(u for u, (v, _) in frames.items() if u not in held and v-u == length
                      and all(ref(u, p) == t for p, t in refs.items()))

    close, = got["close"]
    free, panic = relative(0x635de30), relative(0x1680cab)
    arc_a, arc_b, ctx = relative(0x5ce8da0), relative(0x5ce86d0), relative(0x5ce90f0)
    unwind = ref(exact(0x5cef850), 126)
    expect = relative(0x1680bd0)
    cleanup = matches(120, {38: close, 69: close, 94: close, 110: unwind, 116: panic})
    expanded = matches(200, {90: close, 104: close, 145: expect, 160: close})
    sleeps = matches(96, {27: arc_a, 44: arc_b, 86: unwind, 92: panic})
    timers = sorted({ref(u, 63) for u in sleeps})
    registrations = sorted({ref(u, 53) for u in cleanup})
    events = sorted({ref(u, 24) for u in cleanup})
    roles = {}
    for va in (0x15a9510, 0x174d3d0, 0x2a9cee0):
        helper = nearest(va, cleanup)
        event = exact(ref(helper, 24))
        registration = exact(ref(helper, 53))
        require(registration == ref(helper, 102), "registration")
        roles[va] = [free, free, event, close, registration, free, unwind, close, registration, unwind, panic]
    for va in (0x15a9670, 0x174d580, 0x2a9d820, 0x16f1690):
        sleep = exact(nearest(va, sleeps))
        timer = exact(ref(sleep, 63))
        require(timer == ref(sleep, 78), "timer")
        prefix = [close, nearest(va, expanded)] if frames[va][0]-va == 208 else [nearest(va, cleanup)]
        roles[va] = [close, arc_a]+prefix+[arc_b, timer, sleep, panic, timer, unwind, panic]

    queue = exact(0x5ce1980)
    message, loc, fail = [ref(queue, p) for p in (146, 153, 164)]
    narrow, = matches(223, {50: message, 57: loc, 68: fail})
    wide, = matches(270, {51: message, 58: loc, 69: fail})
    contexts = [narrow, wide]
    cores = matches(143, {40: free, 69: free, 101: free, 125: free})
    deferred = matches(191, {92: free, 173: free})
    for va in (0x15deb40, 0x2ab8830):
        branch, core, defer = [nearest(va, family) for family in (contexts, cores, deferred)]
        require("current_thread..Core" in old[core]["label"] and "defer..Defer" in old[defer]["label"], "roles")
        roles[va] = [ctx, branch, arc_b, core, free, core, defer, panic,
                     branch, defer, panic, panic, free, unwind, panic]

    cells = [ref(u, 208) for u in (0x15c0d40, 0x17349d0)]
    require(cells == [ref(0x15bc690, 46), ref(0x1731e40, 67)] and all(frames[u][0]-u == 128 for u in cells),
            "cell cleanup")
    for va in (0x15bb3e0, 0x1730360):
        roles[va] = [free, free, nearest(va, cells), free, free, unwind]

    witnesses = dict(cleanup=cleanup, expanded=expanded, sleeps=sleeps, timers=timers,
                     registrations=registrations, events=events, cores=cores,
                     deferred=deferred, contexts=contexts, cells=cells)
    groups = list(witnesses.values()) + [[free, close, panic], [arc_a, arc_b, ctx]]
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

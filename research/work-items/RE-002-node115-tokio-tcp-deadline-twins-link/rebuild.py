"""Resolve TCP timer and frame cleanup placements for six newly registered twins."""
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
READER = BASE+"RE-012-node115-frame-read/"
ASYNC = BASE+"RE-012-node115-async-greeting/"
CHUNK = BASE+"RE-012-node115-chunk-write/"
TWIN = BASE+"RE-001-node115-foundation-fde-twins/"
PINS = {
    READER+"rebuilt.hex": "ba720e7fda68833318b61e0df5f72fba4b06137f54fc95683ca5cebfeea430f5",
    READER+"records.json": "e69ff1e6bbfe85a91c6a7ba6aa4cd093a9febbfcb37806a59834124601815df8",
    ASYNC+"rebuilt.hex": "641c92d1cc82c4e493ff93503064c68111d0ff6c3b38d96e541f3615cd45f72a",
    ASYNC+"records.json": "7f9a2a8ea158276505a1623f497d93a11ece2d0d5589c75cbf41708fa7d07771",
    CHUNK+"rebuilt.hex": "cf0c674d9b3126570051aad38f3878f113844f0addba8f4bedefdf71be71500a",
    CHUNK+"records.json": "3f16288e629c1d8c4939b15595c2d082df7f6b55f320391612b5783b40f67d1b",
    TWIN+"windows-dependency.json": "df68ca2695929a6ae787bdbe9b765a980f6336d94d17ab6b1004641a063dd500",
}
WINDOWS = "03fce15dd0c3bd3ca115918853c6960b51b30a87936a7fcfee04ea6d936502b7"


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


    jobs = {0x2aaac50: (CHUNK, 9), 0x2c91ef0: (READER, 8), 0x2c92270: (READER, 9),
            0x2c92940: (READER, 6), 0x2c92e50: (READER, 7), 0x2ca6cb0: (ASYNC, 3)}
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


    panic, free = relative(0x1680cab), relative(0x635de30)
    unwind = ref(exact(0x5cef850), 126)
    arc_a, arc_b = relative(0x5ce8da0), relative(0x5ce86d0)
    listen = exact(ref(0x2a64130, 1482))
    body = exact(ref(0x2c870b0, 72))
    outbound = exact(ref(0x5a2f550, 153))
    require(listen == ref(0x2a9e950, 63) == ref(0x2a9e950, 78), "listener timer")
    require(body == ref(0x2c870b0, 87) == ref(0x2c83740, 210) == ref(0x2c83740, 277), "body timer")
    require(len({listen, body, outbound}) == 3, "timer groups")
    pair = [ref(0x2c8a330, p) for p in (257, 79)]
    require(pair == [ref(0x2ca4090, p) for p in (247, 110)] == [ref(0x2ca9d90, p) for p in (81, 59)],
            "body then header")
    consumer = 0x2cad9b0
    framed = ref(consumer, 4768)
    require(framed == ref(consumer, 4870) == ref(consumer, 17363), "cancellation")
    tasks = [ref(consumer, p) for p in (16719, 16703, 16784, 16765)]
    chunk = ref(0x2b7a290, 4625)
    require(tasks[::2] == pair and sorted(held) == [chunk]+tasks+[framed], "cleanup callers")
    roles = {framed: [pair[0], free, pair[1], free, unwind]}
    for u in [chunk]+tasks:
        timer = listen if u == chunk else body
        roles[u] = [arc_a, arc_b, timer, timer, panic, unwind]
    groups = [[arc_a, arc_b, panic, free], [body, listen, outbound], tasks+[chunk]]
    options = {v: group for group in groups for v in group}
    witnesses = dict(body_header=pair, cancellation=framed, tasks=tasks, chunk=chunk,
                     timers=[listen, body, outbound])
    packed, records, alternatives = bytearray(), [], []
    for va in sorted(held):
        row = old[va]
        end, fde = frames[va]
        require(row["end"] == end, "extent")
        prior = payload(row["source"], end-va)
        group, index = jobs[va]
        table = group+"records.json"
        orig = files[table]["records"][index]
        require(row["id"] == f"node115-fde-deptwin-{va:x}", "owner")
        twin = files[TWIN+"windows-dependency.json"]["records"][row["relocations"]["pointer"][1]]
        require(twin["start"] == va and twin["end"] == end and twin["canonical_start"] == orig["start"]
                and orig["source_size"] == end-va and twin["relocations"] == orig["relocations"], "source")
        raw = files[group+"rebuilt.hex"][orig["source_offset"]:orig["source_offset"]+end-va]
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
        require([int(x["va"], 16) for x in twin["relocation_destinations"]] == roles[va], "prior destinations")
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
        build.update(source=dict(path=group+"rebuilt.hex", offset=orig["source_offset"], encoding="hex",
                                 body_sha256=digest(raw)),
                     relocations=dict(path=table, pointer=["records", index, "relocations"]))
        item = dict(start=va, end=end, length=len(raw), fde=fde, builds=[build], sha256=digest(image),
                    offset=len(packed), unlinked_sha256=digest(raw),
                    before_raw_equal_bytes=sum(a == b for a, b in zip(raw, image)),
                    previous_equal_bytes=sum(a == b for a, b in zip(prior, image)),
                    id=row["id"], status="upgrade", prior_sha256=digest(prior),
                    component=row["component"], dependency=row["dependency"])
        require(not placed and raw == prior, "earlier compiler section")
        records.append(item)
        packed.extend(image)
    report = dict(target_sha256=TARGET, registry_sha256=WINDOWS, pins=PINS, records=records,
                  witnesses=witnesses, alternatives=alternatives, code_bytes=len(packed), code_sha256=digest(packed))
    return {"linked-code.bin": packed,
            "linked-comparison.json": (json.dumps(report, separators=(",", ":"), sort_keys=True)+"\n").encode()}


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

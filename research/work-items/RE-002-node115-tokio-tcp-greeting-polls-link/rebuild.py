"""Resolve TCP greeting and timed-write polling and encoded-size calls."""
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
ASYNC = BASE+"RE-012-node115-async-greeting/"
GREETING = BASE+"RE-012-node115-greeting-write/"
CHUNK = BASE+"RE-012-node115-chunk-write/"
PINS = {
    ASYNC+"rebuilt.hex": "641c92d1cc82c4e493ff93503064c68111d0ff6c3b38d96e541f3615cd45f72a",
    ASYNC+"records.json": "7f9a2a8ea158276505a1623f497d93a11ece2d0d5589c75cbf41708fa7d07771",
    GREETING+"rebuilt.hex": "644f3347bbacdd1a15e6d8391cd1baec6d1c9867a5760f33e943e058b364b5d2",
    GREETING+"records.json": "a24b4fa4fe40bc972fe9c8abe492ff8bea7a2f2eef5a9be0a6a01c504269547d",
    CHUNK+"rebuilt.hex": "cf0c674d9b3126570051aad38f3878f113844f0addba8f4bedefdf71be71500a",
    CHUNK+"records.json": "3f16288e629c1d8c4939b15595c2d082df7f6b55f320391612b5783b40f67d1b",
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


    previous = {0x232b860: (GREETING, 2), 0x58238a0: (GREETING, 3), 0x2b79e30: (ASYNC, 0),
                0x2b7a140: (GREETING, 0), 0x5ab6ce0: (CHUNK, 0)}
    jobs = dict(previous)
    jobs[0x5823750] = GREETING, 3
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

    alloc = relative(0x6355830)
    fail = relative(0x141e264)
    free = relative(0x635de30)
    panic = relative(0x1680cab)
    resume, after = relative(0x1681e80), relative(0x1681e60)
    unwind = ref(exact(0x5cef850), 126)
    client, listener = 0x5ab2e60, 0x2b67e50
    require(client not in held and listener not in held, "disjoint callers")

    def paired(first, second):
        result = []
        for u, (v, _) in frames.items():
            if v-u == first:
                next_u = (v+15) & ~15
                if next_u in frames and frames[next_u][0]-next_u == second:
                    result.append((u, next_u))
        match, = result
        return match

    sizes = {0x232b860: (817, 1305), 0x58238a0: (792, 1286), 0x5823750: (1217, 1591)}
    pairs = {u: paired(*n) for u, n in sizes.items()}
    roles = {}
    for va, (begin, end) in pairs.items():
        require(begin not in held and end not in held, "encoder helpers")
        roles[va] = [begin, alloc, fail, end, free, fail, free, unwind]

    def record(va):
        group, index = jobs[va]
        return files[group+"records.json"]["records"][index]

    polls = (0x2b79e30, 0x2b7a140, 0x5ab6ce0)
    starts = {u+record(u)["relocations"][0]["offset"]+13: u for u in polls}
    tables = {}
    for p, (delta,) in enumerate(struct.iter_unpack("<i", literals)):
        t = start+4*p
        if t+delta not in starts:
            continue
        u = starts[t+delta]
        if t+16 > start+len(literals):
            continue
        targets = [t+x for x in struct.unpack_from("<4i", literals, 4*p)]
        if all(u <= q < frames[u][0] for q in targets) and len(set(targets)) == 4:
            require(u not in tables, "ambiguous table")
            tables[u] = (t, targets)
    require(set(tables) == set(polls), "all jump tables")

    def locations(path, line, col):
        out = []
        for u, dest in dynamic.items():
            if not start <= dest < start+len(literals) or data[dest:dest+len(path)] != path:
                continue
            if struct.unpack_from("<QII", data, u-8192+8) == (len(path), line, col):
                out.append(u)
        return sorted(out)

    read_loc = locations(b"net_utils/src/tcp/read.rs", 19, 110)
    send_loc = locations(b"net_utils/src/tcp/write.rs", 11, 17)
    auto_loc = locations(b"net_utils/src/tcp/write.rs", 15, 120)
    a, b = ref(listener, 409), ref(listener, 424)
    require([a, b] == [ref(listener, 439), ref(listener, 454)] == [read_loc[0], send_loc[0]], "listener")
    require(b+0x48 == auto_loc[0] and send_loc[-1]+0x60 == auto_loc[-1], "write location clusters")
    c = auto_loc[-1]
    rx, tx = ref(listener, 2392), ref(listener, 1638)
    require(rx == ref(0x2ad7140, 8979) and tx == ref(0x2accee0, 13523), "frame polls")
    header, body = ref(0x2a9d0a0, 83), ref(0x2a9d0a0, 223)
    err = ref(listener, 2723)
    require(err == ref(0x2ad7140, 10332), "decode error")
    read_drop, send_drop = ref(listener, 501), ref(listener, 1706)
    require(read_drop == ref(0x2ad7140, 1364) and send_drop == ref(0x2a9ce70, 30), "frame drops")
    chunks, client_drop = ref(client, 1610), ref(client, 1660)
    require(client_drop == ref(client, 1894) == ref(0x5a41000, 122), "client drop")
    decode, = [u for u, r in old.items() if "TCP greeting limited decode wrapper" in r["label"]]
    encode, = [u for u, r in old.items() if "TCP shared greeting encode wrapper" in r["label"]]
    roles[0x2b79e30] = [tables[0x2b79e30][0], rx, header, body, free, decode, free, err,
                        a, resume, a, after, free, unwind, unwind, free, unwind, read_drop, unwind, panic]
    roles[0x2b7a140] = [tables[0x2b7a140][0], encode, tx, send_drop, free, b, resume, b, after, unwind,
                        send_drop, free, unwind, panic]
    roles[0x5ab6ce0] = [tables[0x5ab6ce0][0], chunks, client_drop, c, resume, c, after, unwind,
                        client_drop, unwind, panic]
    witnesses = dict(tables=tables, pairs=pairs, read=read_loc, send=send_loc, timed=auto_loc)
    families = [[alloc, fail, free, panic], [resume, after], [decode, encode], [header, body, err],
                [read_drop, send_drop, client_drop], [rx, tx, chunks], read_loc, send_loc, auto_loc,
                [x[0] for x in tables.values()], [p[0] for p in pairs.values()], [p[1] for p in pairs.values()]]
    options = {x: family for family in families for x in family}
    packed, records, alternatives = bytearray(), [], []
    for va in sorted(held):
        row = old.get(va)
        end, fde = frames[va]

        group, index = jobs[va]
        table = group+"records.json"
        orig = files[table]["records"][index]
        require(orig["end"]-orig["start"] == end-va, "compiler size")
        raw = files[group+"rebuilt.hex"][orig["source_offset"]:orig["source_offset"]+end-va]
        require(digest(raw) == orig["source_body_sha256"], "raw digest")
        refs = orig["relocations"]
        fields = [[r["offset"], r["kind"], None, dest, r["addend"]]
                  for r, dest in zip(refs, roles[va], strict=True)]
        name = orig.get("symbol") or orig["name"]
        image = apply(raw, va, fields)
        target = read(va)
        require(image == target, "unmasked "+hex(va))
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
                    status="new", id=f"node115-tokio-tcp-greeting-polls-{va:x}")
        if va in previous:
            require(row["end"] == end and row["target_body_sha256"] == digest(image)
                    and row["source"]["path"] == group+"rebuilt.hex" and payload(row["source"], end-va) == raw
                    and orig["start"] == va and lookup(row["relocations"]) == refs, "prior")
            item.update(id=row["id"], status="upgrade", component=row["component"],
                        prior_sha256=digest(raw), previous_equal_bytes=item["before_raw_equal_bytes"])
            if "dependency" in row:
                item["dependency"] = row["dependency"]
        else:
            require(not any(q < end and r["end"] > va for q, r in old.items()), "overlap")
            item.update(component="transport")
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

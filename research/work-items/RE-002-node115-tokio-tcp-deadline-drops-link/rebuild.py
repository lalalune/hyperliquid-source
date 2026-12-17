"""Resolve TCP listener and client timeout and cleanup functions."""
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
GREETING = BASE+"RE-012-node115-greeting-write/"
READER = BASE+"RE-012-node115-frame-read/"
DEADLINE = BASE+"RE-012-node115-client-deadlines/"
CLIENT = BASE+"RE-012-node115-tcp-client/"
CHUNK = BASE+"RE-012-node115-chunk-write/"
ASYNC = BASE+"RE-012-node115-async-greeting/"
PINS = {
    GREETING+"rebuilt.hex": "644f3347bbacdd1a15e6d8391cd1baec6d1c9867a5760f33e943e058b364b5d2",
    GREETING+"records.json": "a24b4fa4fe40bc972fe9c8abe492ff8bea7a2f2eef5a9be0a6a01c504269547d",
    READER+"rebuilt.hex": "ba720e7fda68833318b61e0df5f72fba4b06137f54fc95683ca5cebfeea430f5",
    READER+"records.json": "e69ff1e6bbfe85a91c6a7ba6aa4cd093a9febbfcb37806a59834124601815df8",
    DEADLINE+"rebuilt.hex": "3a57fd66c186f6ed16c752fe9bb3fa63fbf6f8bf7ccefdc98e5b66523d97044c",
    DEADLINE+"records.json": "5eec00ff80614717b6dddd85722bf70a528ff0004c248ab654dc18095b69090d",
    CLIENT+"rebuilt.hex": "1546dafabd4ccddae3787da740dcf38bc13a7d9ecb3c3550224ed694a7af9dc8",
    CLIENT+"records.json": "6a2d96c0cc97477860f7aa0c78434d742f2b3e1ad5a22213b932707f28df691b",
    CHUNK+"rebuilt.hex": "cf0c674d9b3126570051aad38f3878f113844f0addba8f4bedefdf71be71500a",
    CHUNK+"records.json": "3f16288e629c1d8c4939b15595c2d082df7f6b55f320391612b5783b40f67d1b",
    ASYNC+"rebuilt.hex": "641c92d1cc82c4e493ff93503064c68111d0ff6c3b38d96e541f3615cd45f72a",
    ASYNC+"records.json": "7f9a2a8ea158276505a1623f497d93a11ece2d0d5589c75cbf41708fa7d07771",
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


    jobs = {}
    for group, indices in [(READER, range(2, 14)), (CHUNK, range(1, 10)), (CLIENT, [4]),
                           (GREETING, [1, 4]), (ASYNC, [3]), (DEADLINE, range(4))]:
        for i in indices:
            va = files[group+"records.json"]["records"][i]["start"]
            require(va not in jobs, "duplicate start")
            jobs[va] = group, i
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

    panic = relative(0x1680cab)
    free = relative(0x635de30)
    unwind = ref(exact(0x5cef850), 126)
    arc_a, arc_b = relative(0x5ce8da0), relative(0x5ce86d0)
    listen_sleep, client_sleep = exact(0x2a9e950), exact(0x5a423a0)
    listen_timer, client_timer = [exact(ref(u, 63)) for u in (listen_sleep, client_sleep)]
    require([listen_timer, client_timer] == [ref(u, 78) for u in (listen_sleep, client_sleep)], "sleep")
    require(listen_timer == ref(0x2a64130, 1482) and client_timer == ref(0x5a2f550, 153), "timer")
    stream = exact(ref(0x5ab3b90, 628))
    error = exact(ref(0x5a439a0, 10))
    require(stream == ref(0x5ab3b90, 1322) == ref(0x5ab3b90, 1979) and error == ref(0x5a4a6f0, 309),
            "connection helpers")

    lookup_sites = {
        "listener_header": [(0x2a9d0a0, 83), (0x2aa1c40, 83)],
        "listener_exact": [(0x2a9d0a0, 223), (0x2aa1c40, 112)],
        "listener_chunks": [(0x2b7a290, 3958), (0x2b7a290, 4643)],
        "header": [(0x5a3ae50, 212), (0x5a3bb70, 73), (0x5a3bb70, 132)],
        "exact": [(0x5a3ae50, 247), (0x5a3bb70, 176), (0x5a3bb70, 237)],
        "chunks": [(0x5ab5be0, 3585), (0x5ab5be0, 4245)],
        "write_body": [(0x5a3d8e0, 53), (0x5a40000, 30), (0x5a41000, 122)],
        "write_timeout": [(0x5ab2e60, 2065), (0x5ab2e60, 2862)],
        "write_transfer": [(0x59f73d0, 2927), (0x5a41550, 90)],
        "read_timeout": [(0x59f73d0, 4621), (0x59f73d0, 8348)],
        "connect_timeout": [(0x5ab2680, 1150), (0x5ab2680, 1824)],
        "connect": [(0x5a4aa40, 96), (0x5a55a90, 73)],
    }
    witnesses = {}
    for role, sites in lookup_sites.items():
        dst, = {ref(u, p) for u, p in sites}
        require(dst in held, "cleanup destination")
        witnesses[role] = dst
    require(len(set(witnesses.values())) == len(witnesses), "distinct cleanup roles")

    def addr(group, index):
        return files[group+"records.json"]["records"][index]["start"]

    h, e, c = [witnesses[k] for k in ("header", "exact", "chunks")]
    lh, le, lc = [witnesses[k] for k in ("listener_header", "listener_exact", "listener_chunks")]
    body, wt, write = [witnesses[k] for k in ("write_body", "write_timeout", "write_transfer")]
    rt, ct, connect = [witnesses[k] for k in ("read_timeout", "connect_timeout", "connect")]
    require((h, e, c, lh, le, lc) == (addr(READER, 6), addr(READER, 8), addr(CHUNK, 8), addr(READER, 10),
                                    addr(READER, 12), addr(GREETING, 4)), "transfer symbols")
    require((rt, ct, connect, body, wt, write) == (addr(READER, 5), addr(DEADLINE, 3), addr(CLIENT, 4),
                                                 addr(CHUNK, 7), addr(CHUNK, 6), addr(CHUNK, 4)), "outer symbols")
    roles = {}
    for timer, tasks in [
            (listen_timer, [lh, le, lc, addr(READER, 11), addr(READER, 13)]),
            (client_timer, [h, e, c, addr(READER, 7), addr(READER, 9), addr(CHUNK, 9)])]:
        for u in tasks:
            roles[u] = [arc_a, arc_b, timer, timer, panic, unwind]
    roles[addr(ASYNC, 3)] = [le, free, lh, free, unwind]
    for u, target in [(addr(GREETING, 1), lc), (body, c)]:
        roles[u] = [target, free, free, unwind, free, free, unwind]
    roles[addr(READER, 2)] = [h, e, free, free, rt, free, free, unwind]
    roles[addr(READER, 3)] = [h, h, rt, e, free, e, free, free, unwind, unwind]
    roles[addr(READER, 4)] = [rt, h, e, free, free, unwind, unwind]
    roles[rt] = [h, arc_a, e, free, arc_b, client_timer, free, client_sleep, panic, client_timer, unwind, panic]
    roles[connect] = [stream, error, error, unwind, error, unwind, panic, unwind]
    roles[ct] = [connect, arc_a, arc_b, client_timer, client_timer, panic, client_sleep, unwind, panic]
    roles[addr(DEADLINE, 0)] = [connect, free, ct, free, unwind]
    roles[addr(DEADLINE, 1)] = [connect, connect, ct, unwind]
    roles[addr(DEADLINE, 2)] = [ct, connect, unwind]
    roles[wt] = [body, arc_a, arc_b, client_timer, client_sleep, panic, client_timer, unwind, panic]
    roles[write] = [wt, body, body, unwind]
    roles[addr(CHUNK, 5)] = [wt, body, unwind]
    roles[addr(CHUNK, 3)] = [body]
    for i in (1, 2):
        roles[addr(CHUNK, i)] = [write, free, free, unwind]
    require(set(roles) == held and len(roles) == 29, "all placements")
    groups = [[arc_a, arc_b, panic, free], [listen_timer, client_timer], [listen_sleep, client_sleep],
              [h, e, c, lh, le, lc], [body, wt, write, rt, ct, connect], [stream, error, unwind]]
    options = {x: group for group in groups for x in group}
    packed, records, alternatives = bytearray(), [], []
    for va in sorted(held):
        row = old[va]
        end, fde = frames[va]
        require(row["end"] == end, "extent")
        prior = payload(row["source"], end-va)
        group, index = jobs[va]
        table = group+"records.json"
        orig = files[table]["records"][index]
        require(orig["start"] == va and orig["end"] == end and orig["source_size"] == end-va, "source")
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

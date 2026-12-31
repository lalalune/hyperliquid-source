"""Resolve related TCP formatters and anyhow helpers."""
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
GOSSIP = BASE+"RE-012-node115-gossip-tcp-greeting/"
ASYNC = BASE+"RE-012-node115-async-greeting/"
CLIENT = BASE+"RE-012-node115-tcp-client/"
TIME = BASE+"RE-001-node115-foundation-time-errors/"
WRITER = BASE+"RE-001-node115-foundation-record-writer/"
SCAN = BASE+"RE-009-node115-checkpoint-scan-errors/"
LISTING = BASE+"RE-001-node115-foundation-listing/"
CONFIG = BASE+"RE-012-node115-ip-config-file/"
PINS = {
    GOSSIP+"rebuilt.hex": "7280d2e7c21e83872341d8a6ae58a461428dddfc7c582459422b4f87e8a4a512",
    GOSSIP+"records.json": "810ae8c7d0ab12ae0b97f0ecc139ed3a96a80866fb565693baae074178d3f476",
    ASYNC+"rebuilt.hex": "641c92d1cc82c4e493ff93503064c68111d0ff6c3b38d96e541f3615cd45f72a",
    ASYNC+"records.json": "7f9a2a8ea158276505a1623f497d93a11ece2d0d5589c75cbf41708fa7d07771",
    CLIENT+"rebuilt.hex": "1546dafabd4ccddae3787da740dcf38bc13a7d9ecb3c3550224ed694a7af9dc8",
    CLIENT+"records.json": "6a2d96c0cc97477860f7aa0c78434d742f2b3e1ad5a22213b932707f28df691b",
    TIME+"rebuilt.hex": "442e382bb98c7890907ae16f7ea4c75a29c5ea07077789b60bb55eb802c5c528",
    TIME+"records.json": "8934d428bf28cd24f3c80f78442dfa8074fdb695f5387e3c05ef5f2ac9ef40c6",
    WRITER+"rebuilt.hex": "1142e87558c772794f6f7e89523badd6e6d47c1165b895dece3e99c34f0f5698",
    WRITER+"records.json": "2dcaed6dfaa28379fefeffd642cb711335b7dbf116371fab5fabcada65851770",
    SCAN+"rebuilt.hex": "43c88033651f7dc8d386f49276e1a519022c184f19eaa7d1973c131db019d410",
    SCAN+"records.json": "f3a27ed9efddc946261f6ea464d7752adcc4e9cbcef6b31c30ea58c9f108a15f",
    LISTING+"rebuilt.hex": "a52ae95806db182de64fe7ac512f84dcd44c873f564ff3041e2fcfb282d9f86e",
    LISTING+"records.json": "871219059ec4d1769eb36045dae87e20ef1a645eb621de95d229ee8c6fdfbb72",
    CONFIG+"rebuilt.hex": "9cc412e9ba929670d3b53f07fb121614d61a7cb0ac7e44da0ec7cfb56a160e8a",
    CONFIG+"records.json": "38ffc082e33d3be3ae22f98a85e42f239d1107592bffc95596f76649362a76ab",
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


    previous = {
        0x14cbdd0: (TIME, 0), 0x14cbe40: (WRITER, 2), 0x150d950: (WRITER, 1),
        0x153dd10: (LISTING, 4), 0x43030c0: (SCAN, 8), 0x4ece1f0: (CLIENT, 7),
        0x4ece230: (CLIENT, 8), 0x5101070: (CONFIG, 3),
    }
    jobs = dict(previous)
    jobs.update(dict.fromkeys([0x16d4650, 0x2a02000, 0x4775b40], (CLIENT, 8)))
    jobs.update(dict.fromkeys([0x16d46c0, 0x2a02070, 0x4303130, 0x47471c0, 0x474f660, 0x4775bb0], (CLIENT, 7)))
    jobs.update(dict.fromkeys([0x15b1300, 0x1742570, 0x26e2a40, 0x2a02770, 0x2cd4190,
                               0x3915cf0, 0x43034f0, 0x4775f40, 0x5966e00], (ASYNC, 4)))
    jobs.update(dict.fromkeys([0x2cd48d0, 0x581ea50, 0x5aa92e0], (GOSSIP, 0)))
    jobs.update({0x57d1010: (GOSSIP, 1), 0x2c98e60: (ASYNC, 6), 0x2ced620: (ASYNC, 1),
                 0x5ab5b50: (ASYNC, 1)})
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

    def slot(u):
        hit, = [p for p, a in dynamic.items() if a == u]
        return hit

    def shapes(length, refs):
        return sorted(u for u, (v, _) in frames.items() if u not in held and v-u == length
                      and all(ref(u, p) == dst for p, dst in refs.items()))

    panic = relative(0x1680cab)
    free = relative(0x635de30)
    unwind = ref(exact(0x5cef850), 126)
    fmt = slot(0x141e3a0)
    capture = slot(0x5c8afb0)
    display = slot(0x1609a70)
    require(fmt == ref(0x1465070, 63) == ref(0x146b1b0, 63), "formatter")
    require("DecodeError" in old[dynamic[display]]["label"], "display")
    alloc, oom = relative(0x6355830), relative(0x141e251)
    long = shapes(167, {66: alloc, 136: oom, 157: unwind, 163: panic})
    short = shapes(171, {60: alloc, 131: oom, 161: unwind, 167: panic})
    short += shapes(169, {61: alloc, 138: oom, 159: unwind, 165: panic})
    strings = sorted(u for u in held if frames[u][0]-u == 110)
    static = sorted(u for u in held if frames[u][0]-u == 51 and jobs[u][0] != GOSSIP)
    pairs = {u: nearest(u, static) for u in strings}
    require(len(strings) == 6 and len(static) == 8 and all(abs(k-v) <= 112 for k, v in pairs.items()),
            "message pairs")
    roles = {}
    for u in strings:
        roles[u] = [capture, nearest(u, long), free, unwind]
    for u in static:
        roles[u] = [capture, nearest(u, short)]
    wrappers = sorted(u for u in held if frames[u][0]-u == 58)
    for u in wrappers:
        selected = nearest(u, strings)
        roles[u] = [fmt, selected, pairs[selected]]

    groups = [m.start()+start for m in re.finditer(b"DefaultSplitClientBlocks", literals)]
    require(len(groups) == 4 and groups[0] == ref(0x2b415d0, 27), "first Debug")
    for u, group in zip([0x2cd48d0, 0x581ea50, 0x5aa92e0], groups[1:], strict=True):
        roles[u] = [group+7, group]
    live = ref(0x156f110, 271)
    require(live == ref(0x156f110, 373) and data[live:live+4] == b"Live", "Live")
    roles[0x57d1010] = [live]

    io_errors = sorted(u for u, r in old.items() if "io..error..Error" in r["label"]
                       and r["end"]-u == 209 and r["source"]["body_sha256"] == r["target_body_sha256"])
    read_msg, = [m.start()+start for m in re.finditer(b"\x16TcpRead::bincode err: \xc0\x00", literals)]
    other = ref(0x5ab25f0, 30)
    role_wrappers = wrappers+[0x2b41590, 0x5aa9050]
    cleanup = [0x2ab3d30, 0x2c98e60, 0x5a4c4c0]
    roles[0x2c98e60] = [free, exact(nearest(0x2c98e60, io_errors))]
    for va in (0x2ced620, 0x5ab5b50):
        drop = nearest(va, cleanup)
        error = roles[drop][1] if drop in held else exact(ref(drop, 42))
        roles[va] = [display, read_msg, nearest(va, role_wrappers), free, error, drop, unwind, panic]
    witnesses = dict(strings=strings, static=static, long=long, short=short, names=groups, io_errors=io_errors)
    families = [long, short, strings, static, groups, [x+7 for x in groups], [read_msg, other],
                [panic, free, capture, fmt, display], cleanup, io_errors, role_wrappers]
    options = {x: family for family in families for x in family}
    require(set(roles) == held, "all jobs")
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
                    status="new", id=f"node115-tokio-tcp-formatting-{va:x}")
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
            if "anyhow" in name:
                item.update(component="foundation", dependency="vendored-crates")
            else:
                item.update(component="transport")
                if va == 0x2c98e60:
                    item["dependency"] = "rust-core"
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

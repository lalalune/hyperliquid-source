"""Resolve TCP lazy initialization and greeting error helpers."""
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
KEYS = BASE+"RE-012-node115-registry-keys/"
GOSSIP = BASE+"RE-012-node115-gossip-tcp-greeting/"
ASYNC = BASE+"RE-012-node115-async-greeting/"
ALIAS = BASE+"RE-002-node115-sysroot-residual-census/"
PINS = {
    KEYS+"rebuilt.hex": "d5139b1cec6eddabfae3bf5d41b53039ee984d947d10a11d878323c2e3ebc056",
    KEYS+"records.json": "edf3338607a15049524390ee56b04ddd0f49804dc7a8b6c9faf7f08676d13635",
    GOSSIP+"rebuilt.hex": "7280d2e7c21e83872341d8a6ae58a461428dddfc7c582459422b4f87e8a4a512",
    GOSSIP+"records.json": "810ae8c7d0ab12ae0b97f0ecc139ed3a96a80866fb565693baae074178d3f476",
    ASYNC+"rebuilt.hex": "641c92d1cc82c4e493ff93503064c68111d0ff6c3b38d96e541f3615cd45f72a",
    ASYNC+"records.json": "7f9a2a8ea158276505a1623f497d93a11ece2d0d5589c75cbf41708fa7d07771",
    ALIAS+"bodies.bin": "2f6df753c73de0242118fe37f2cd18dd29ce7842b1ace3729c4da7fccb633d14",
    ALIAS+"census.json": "38e8cb00c4889f5e9a790219ffca0b1b254549331307ac4f1e3940e05816acdf",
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


    jobs = {}
    for group, indices in [(KEYS, range(11, 19)), (GOSSIP, [0, 1]), (ASYNC, [1, 2, 4, 5, 6, 7])]:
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
    unwrap = relative(0x1680c10)
    poison = relative(0x5c9d1a0)
    unwind = ref(exact(0x5cef850), 126)
    first, second = ref(0x4780350, 59), ref(0x47830b0, 86)
    require(first == ref(0x47808a0, 59) and second == ref(0x4783240, 86), "Once siblings")
    require(first < second and dynamic[first] == dynamic[second], "Once locations")
    for u, p in ((0x4780350, 59), (0x47808a0, 59), (0x47830b0, 86), (0x4783240, 86)):
        require(ref(u, p+6) == unwrap and ref(u, p+12) == poison, "Once slots")
    roles = {}
    for u, (group, _) in sorted(jobs.items()):
        if group == KEYS:
            location = first if abs(u-0x47808a0) < abs(u-0x47830b0) else second
            roles[u] = [location, unwrap, poison]

    def strings(word):
        return [start+m.start() for m in re.finditer(re.escape(word), literals)]

    def format_string(word):
        p, = strings(bytes([len(word)])+word+bytes([192, 0]))
        return p

    names = strings(b"DefaultSplitClientBlocks")
    require(len(names) == 4, "group names")
    lives = strings(b"Live")
    live = ref(0x57d1010, 14)
    require(live in lives and live == ref(0x156f110, 271), "Live")
    roles[0x2b415d0] = [names[0]+7, names[0]]
    roles[0x2c7bc50] = [live]

    display = ref(0x2ced620, 18)
    require(display == ref(0x5ab5b50, 18) and dynamic[display] == 0x1609a70, "DecodeError")
    fmt, listener_a, listener_b = [ref(0x26e2a40, p) for p in (26, 34, 54)]
    require([fmt, listener_a, listener_b] == [ref(0x2a02770, p) for p in (26, 34, 54)], "format listener")
    rpc_a, rpc_b = [ref(0x5101070, p) for p in (34, 54)]
    require([fmt, rpc_a, rpc_b] == [ref(0x5966e00, p) for p in (26, 34, 54)], "format client")
    require(dynamic[fmt] == 0x141e3a0, "format slot")
    read_msg = format_string(b"TcpRead::bincode err: ")
    rpc = format_string(b"TcpClient::read_bincode_response decode err: ")
    require(read_msg == ref(0x2ced620, 30) == ref(0x5ab5b50, 30), "reader")
    roles[0x2b41590] = [fmt, listener_a, listener_b]
    roles[0x5aa9050] = [fmt, rpc_a, rpc_b]
    for u, text_ptr, outer, drop, error in [
            (0x2b7a0b0, read_msg, 0x2b41590, 0x2ab3d30, exact(0x2ab0780)),
            (0x5ab25f0, rpc, 0x5aa9050, 0x5a4c4c0, exact(0x5a4b8f0))]:
        require("DecodeError" in old[drop]["label"] and frames[error][0]-error == 209, "error family")
        roles[drop] = [free, error]
        roles[u] = [display, text_ptr, outer, free, error, drop, unwind, panic]
    require(ref(0x2a90e10, 56) == 0x2b41590 and ref(0x5a2f670, 56) == 0x5aa9050, "format wrappers")
    require(ref(0x5ab5b50, 126) == 0x5a4c4c0, "client cleanup")
    witnesses = dict(locations=[first, second], names=names, lives=lives)
    groups = [[first, second], names, [x+7 for x in names], lives, [read_msg, rpc],
              [unwrap, poison, display, fmt, free, panic], [listener_a, rpc_a], [listener_b, rpc_b],
              [0x2b41590, 0x5aa9050], [0x2ab3d30, 0x5a4c4c0], [0x2ab0780, 0x5a4b8f0]]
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
        require(orig["start"] == va and orig["end"] == end and orig.get("source_size", end-va) == end-va, "source")
        raw = files[group+"rebuilt.hex"][orig["source_offset"]:orig["source_offset"]+end-va]
        require(digest(raw) == orig["source_body_sha256"], "raw digest")
        refs = orig["relocations"]
        fields = [[r["offset"], r["kind"], None, dest, r["addend"]]
                  for r, dest in zip(refs, roles[va], strict=True)]
        pending = {x["offset"] for x in lookup(row["relocations"])}
        placed = [field for field in fields if field[0] not in pending]
        require(apply(raw, va, placed) == prior, "prior placements")
        name = orig.get("symbol") or orig["name"]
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
                    component=row["component"])
        if "dependency" in row:
            item["dependency"] = row["dependency"]
        require(not placed and raw == prior, "earlier compiler section")
        if group == KEYS:
            sibling = row["prior_candidate"]
            require(sibling["id"] == f"node115-rsc-{va:x}" and sibling["source"]["path"] == ALIAS+"bodies.bin"
                    and payload(sibling["source"], len(raw)) == raw, "sysroot candidate")
            old_refs = lookup(sibling["relocations"])
            require([(k["offset"], k["kind"], k["addend"]) for k in old_refs]
                    == [(f[0], f[1], f[4]) for f in fields], "sysroot operands")
            item.update(sysroot_id=sibling["id"], sysroot_source=sibling["source"])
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

"""Resolve Hyper H2Upgraded asynchronous read placements."""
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
W3 = BASE+"RE-002-node115-zforks-wave3-byte-matches/"
PEER = BASE+"RE-002-i3929-zforks-vendor-peer-relocations/"
PINS = {
    W3+"bodies.bin": "3ebd0d9095d56529d7eddadf38029a54098c26e16466f09032d1a17c5594dc88",
    W3+"records.json": "1636da857dcf05ff78f791a97e363b3c663f939d91310440d70b77a3a9efaea6",
    PEER+"placed.bin": "c3654b413fa3725d7cc2b8e00801cb52b057da7e9928f3b03d20b10aa630dbf1",
    PEER+"comparison.json": "93db59eddb1a06583631af54d9af4df4acae04b42a423f2e86a489810d8c8e7a",
    PEER+"rejected.bin": "bba660a15cd74ec671f7d47e2e733d3f133529bea888dc79a32cb80b84e62776",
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


    jobs = {0x14e3a10: (W3, 11), 0x175dac0: (W3, 76), 0x2a1a6e0: (W3, 100)}
    peers = {0x175dac0: 71, 0x2a1a6e0: 200}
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


    alternate = 0x2a1a210
    prefix = [ref(alternate, p) for p in (101, 181, 252, 333)]
    memcpy, = got["memcpy"]
    require(prefix == [memcpy, ref(0x2e72dc0, 665), ref(0x2e72dc0, 102), ref(0x14e4320, 425)],
            "independent stream calls")
    io_new, err = ref(alternate, 684), ref(alternate, 913)
    require(io_new == relative(0x5cf57b0) and err == ref(0x14e41e0, 91) == ref(0x14e41e0, 299), "errors")
    require(dynamic[io_new-8] == 0x2e84810 and "Recorder11record_data" in old[dynamic[io_new-8]]["label"],
            "adjacent Hyper recorder")
    fmt, = [start+m.start() for m in re.finditer(re.escape(b"!cannot advance past `remaining`"), literals)]
    require(fmt == ref(alternate, 1077), "diagnostic")
    slice_fail = relative(0x16817e0)
    panic_fmt = relative(0x1680e80)
    panic_sub = relative(0x1681e40)
    add = relative(0x1681da0)
    unwind = ref(exact(0x5cef850), 126)
    panic = relative(0x1680cab)
    require([slice_fail, panic_fmt, panic_sub, add, unwind, unwind, panic] ==
            [ref(alternate, p) for p in (1025, 1095, 1108, 1121, 1160, 1213, 1219)], "panic paths")

    def location(path, line, column):
        return sorted(u for u, v in dynamic.items() if start <= v < start+len(literals)
                      and data[v:v+len(path)] == path and
                      struct.unpack_from("<QII", data, u-8192+8) == (len(path), line, column))

    source = b"z_forks/hyper-fork/src/proto/h2/mod.rs"
    vendor = b"/home/ubuntu/hl/code_Mainnet/z_vendor/"
    sites = location(source, 329, 18)
    buffer = location(vendor+b"tokio/src/io/read_buf.rs", 182, 9)
    bounds = location(vendor+b"bytes/src/bytes.rs", 707, 9)
    ordered = sorted(held)
    formatters = sorted(q for q, row in old.items() if "3fmt3numyNtB7_5Debug" in row["label"]
                        and row["end"]-q == 421 and row["source"]["body_sha256"] == row["target_body_sha256"])
    roles, chosen = {}, []
    for i, (u, site) in enumerate(zip(ordered, sites, strict=True)):
        advance = max(x for x in bounds if x < site)
        sub = max(x for x in buffer if x < advance)
        number = ref(alternate, 1050) if i == 2 else max(x for x in formatters if x < u)
        chosen.append(number)
        roles[u] = prefix+[io_new-8, io_new, err, site, slice_fail, number, fmt, advance, panic_fmt, sub,
                           panic_sub, site, add, unwind, unwind, panic]
    require(roles[ordered[1]][9] == ref(0x1758210, 352) and roles[ordered[1]][11] == ref(0x1758210, 386),
            "second formatter")
    require(roles[ordered[2]][11] == ref(alternate, 1084) and roles[ordered[2]][13] == ref(alternate, 1102),
            "third formatter")
    groups = [prefix[1:], [io_new-8, io_new, err, ref(alternate, 506), ref(alternate, 1001)],
              sites, buffer, bounds, chosen, [slice_fail, panic_fmt, panic_sub, add, panic]]
    options = {x: group for group in groups for x in group}
    uses = dict(sites=sites, buffers=buffer, bounds=bounds, formatters=chosen, other=alternate)
    packed, records, alternatives = bytearray(), [], []
    for va in sorted(held):
        row = old[va]
        end, fde = frames[va]
        require(row["end"] == end, "extent")
        prior = payload(row["source"], end-va)
        group, index = jobs[va]
        table = group+"records.json"
        orig = files[table]["records"][index]
        require(orig["start"] == va and orig["end"] == end and "H2Upgraded" in orig["symbol"], "source")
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
        if va in peers:
            peer = files[PEER+"comparison.json"]["records"][peers[va]]
            q = peer["rejected_offset"]
            rejected = files[PEER+"rejected.bin"][q:q+len(raw)]
            require(peer["start"] == va and peer["peer"] == min(held) and peer["unlinked_sha256"] == digest(raw)
                    and digest(rejected) == peer["trial_sha256"] and rejected != image, "rejected peer")
            trial_fields = [x.copy() for x in fields]
            for x, y in zip(trial_fields, roles[min(held)], strict=True):
                x[3] = y
            require(peer["destinations"] == roles[min(held)] and apply(raw, va, trial_fields) == rejected
                    and peer["source_body_sha256"] == digest(prior), "earlier trial")
            item["peer_rejection"] = dict(path=PEER+"rejected.bin", offset=q, length=len(raw),
                                          body_sha256=digest(rejected))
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

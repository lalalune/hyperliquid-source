"""Resolve Tokio Core::poll task and DNS methods."""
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
        if k == 22:
            loads = {bytes.fromhex("4c8b25"): bytes.fromhex("49c7c4"),
                     bytes.fromhex("4c8b3d"): bytes.fromhex("49c7c7")}
            image[p-3:p] = loads[bytes(image[p-3:p])]
            struct.pack_into("<i", image, p, dst)
        else:
            require(k in (2, 4, 9) and add == -4, "pc-relative field")
            struct.pack_into("<i", image, p, dst+add-va-p)
    return bytes(image)


def pc(code, va, p):
    return va+p+4+struct.unpack_from("<i", code, p)[0]


BASE = "research/work-items/"
TLS = BASE+"RE-002-node115-rust-tls-runtime-census/"
PINS = {
    TLS+"bodies.bin": "f57fe8e3333867a792fe5666d5bb345e4fa867e9fdcbfb8c084fbf728375e5dc",
    TLS+"census.json": "ccda589f038e871131cd0f7f37080eefa53fd8a476fd876477ec6aea4c50b1d9",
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


    jobs = {u: (TLS, j) for u, j in [(0x15fdaf0, 22), (0x15fe100, 26),
                                      (0x15fe660, 28), (0x2e913f0, 145)]}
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


    callers = [(0x147ba80, 173), (0x147ae80, 173), (0x147cf10, 185), (0x2e8e040, 182)]
    require([ref(u, p) for u, p in callers] == sorted(held), "callers")
    tls, = {struct.unpack_from("<i", read(u), p)[0] for u, p in
            ((0x14e1e90, 23), (0x1606fd0, 36), (0x2e91590, 24))}
    require(tls < 0, "TLS")
    task = exact(0x5cdf410)
    register, guard, cleanup, panic, expect = [relative(a) for a in
        (0x5ca0d20, 0x5cf6e20, 0x1680cab, 0x1680e80, 0x1680bd0)]
    unwind = ref(0x14e1e90, 479)
    require(ref(exact(0x2e91590), 300) == unwind, "unwind")
    stages = [exact(ref(u, p)) for u, p in [(0x147ba80, 498), (0x147ae80, 482), (0x2e8e040, 443)]]
    require(stages == [ref(u, p) for u, p in [(0x147db20, 527), (0x147e350, 507), (0x2e8e460, 102)]],
            "stages")
    drop, = {ref(u, p) for u, p in [(0x15f3120, 32), (0x15f3420, 115), (0x15fff60, 109)]}
    clock = [0x14fc520, 0x14fc040]
    require([ref(u, 29) for u in clock] == [ref(0x14fbc70, 18)]*2 and
            [ref(u, p) for u, p in zip(clock, [108, 115], strict=True)] == [ref(0x14fbc70, 63)]*2 and
            [ref(u, p) for u, p in zip(clock, [723, 725], strict=True)] == [ref(0x14e5aa0, 10)]*2, "clock pair")
    require([ref(u, len(read(u))-4) for u in clock] == [unwind, cleanup], "cleanup ordering")
    join, = [u for u, (end, _) in frames.items() if u not in held and end-u == 1501
             and ref(u, 510) == ref(0x15ec6e0, 485)]
    dns, = [u for u, (end, _) in frames.items() if u not in held and end-u == 478 and
            dynamic.get(ref(u, 308)) == 0x5ca7d60 and ref(u, 441) == expect]
    log, source = ref(dns, 423), ref(dns, 430)
    require(data[dynamic[source]:dynamic[source]+44] == b"z_forks/hyper-fork/src/client/connect/dns.rs", "DNS")
    addr_drop, = [u for u, (end, _) in frames.items() if u not in held and end-u == 48
                  and ref(u, 44) == ref(0x2e916d0, 116) and dynamic.get(ref(u, 35)) == 0x635de30]
    require(ref(0x2e8eb60, 71) == ref(addr_drop, 44), "drop edge")

    def sites(path, line, col):
        return sorted(u for u, v in dynamic.items() if start <= v < start+len(literals)
                      and data[v:v+len(path)] == path and
                      struct.unpack_from("<QII", data, u-8192+8) == (len(path), line, col))

    def tokens(text):
        return [start+m.start() for m in re.finditer(re.escape(text), literals)]

    prefix = b"/home/ubuntu/hl/code_Mainnet/z_vendor/tokio/src/runtime/"
    cores = sites(prefix+b"task/core.rs", 373, 26)
    blocking = sites(prefix+b"blocking/task.rs", 32, 14)
    unexpected = tokens(b"internal error: entered unreachable code: unexpected stage")
    twice = tokens(b"[internal exception] blocking task ran twice.")
    require(len(cores) == len(unexpected) == 7 and len(blocking) == len(twice) == 5, "panic copies")
    msg, loc = ref(0x15fd8b0, 77), ref(0x15fd8b0, 84)
    require((msg, loc) == (ref(0x15fe550, 74), ref(0x15fe550, 81)) ==
            (unexpected[0], cores[0]), "core peers")
    dns_msg = min(unexpected, key=lambda x: abs(x-log))
    dns_loc = min(cores, key=lambda x: abs(x-source))
    error = min(twice, key=lambda x: abs(x-log))
    line = min(blocking, key=lambda x: abs(x-source))
    require(unexpected.index(dns_msg) == cores.index(dns_loc) and
            twice.index(error) == blocking.index(line), "local copies")
    head = [tls, msg, loc, panic, task, register]
    tail = [guard, unwind, cleanup]
    roles = {
        0x15fdaf0: head+[join, stages[0], task, register]+tail,
        0x15fe100: head+[clock[0], stages[1], task, register]+tail,
        0x15fe660: head+[clock[1], task, register, drop, task, register, guard, cleanup]+tail,
        0x2e913f0: [tls, dns_msg, dns_loc, panic, task, register, dns, task, register, stages[2],
                    error, line, expect, addr_drop, cleanup]+tail}
    options = {v: group for group in [unexpected+twice, cores+blocking,
                                       [register, guard, cleanup, panic, expect], clock+[join, dns],
                                       stages+[drop, addr_drop]] for v in group}
    uses = dict(callers=callers, tls=tls, clock=clock, join=join, dns=dns, stages=stages,
                drop=drop, addr_drop=addr_drop, cores=cores, blocking=blocking,
                unexpected=unexpected, twice=twice, anchors=[log, source])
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
                "runtime4task4core17Core" in orig["symbol"], "source")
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
        records.append(item)
        packed.extend(image)
    report = dict(target_sha256=TARGET, registry_sha256=WINDOWS, pins=PINS, records=records,
                  uses=uses, alternatives=alternatives, code_bytes=len(packed), code_sha256=digest(packed))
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

"""Resolve seven Tokio TCP cleanups from independent Rust builds."""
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


PROBE = "research/work-items/"
TCP = "RE-002-node115-tokio-semaphore-link/probe/"
DEADLINE = "RE-012-node115-client-deadlines/"
SOURCE = {
    TCP+"Cargo.toml": "917a2dc50bd746db817e9162a8d209a4e23130739620068649a1ddaa799cf330",
    TCP+"Cargo.lock": "5e9bdc276157875af761db7580a6cd5ad6bd4cb2bdf4628b935711bedc6510ca",
    TCP+"src/main.rs": "472268f6c414edc53fda275c5806fa46664d4fc33cf9f02fa01c9a0746f622e3",
    DEADLINE+"Cargo.toml": "4552d2c68f64290cdc8413839cfe54046cbceafa4adb3984134132ed50006d92",
    DEADLINE+"Cargo.lock": "94674611b8a5f924cc713174b4c427d58ad1752aab2e542b2739e3e633ea2779",
    DEADLINE+"src/main.rs": "d85c8cfc91cec31efdbeced92c5243b3089970fe2e27ceb7992ca5a23b21ae9f",
}
PINS = {
    "deadlines-851b7a9a234b3f38.deadlines.11ffee0b148e3dcd-cgu.0.rcgu.o":
        "9bbe13d71aef8aaf93fe82d4fc235a2bbb012a9036d3bf4400cbf3743541c07a",
    "tcpprobe-57d174ac48d4df4c.tokio-be55f6c78978cad3.tokio.62d05bdca1af1056-cgu.02.rcgu.o.rcgu.o":
        "b24ab2ae3e74f803925de0e40b43fa94018dd0ece8c1fd47e547f9f15016cce0",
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
    for path, expected in SOURCE.items():
        checked(args.source_root/PROBE/path, expected)
    paths = list(PINS)
    objects = [ELFFile(io.BytesIO(checked(args.input_root/name, PINS[name]))) for name in paths]

    syms = elf.get_section_by_name(".dynsym")
    dynamic, got = {}, {}
    for r in elf.get_section_by_name(".rela.dyn").iter_relocations():
        if r["r_info_type"] == 8:
            dynamic[r["r_offset"]] = r["r_addend"]
        if r["r_info_type"] == 6:
            key = syms.get_symbol(r["r_info_sym"]).name
            got.setdefault(key, []).append(r["r_offset"])


    jobs = dict.fromkeys((0x15ae1e0, 0x174fda0, 0x2ac8b40), (0, 84, "connect_mio"))
    jobs.update(dict.fromkeys((0x16f3e80, 0x26b65c0, 0x2e6b220, 0x2e6b2f0), (1, 42, "PollEvented")))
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

    def candidates(name, sizes):
        return sorted(u for u, r in old.items() if u not in held and name in r["label"]
                      and r["end"]-u in sizes and r["source"]["body_sha256"] == r["target_body_sha256"])

    panic = relative(0x1680cab)
    expect = relative(0x1680bd0)
    unwind = ref(exact(0x5cef850), 126)
    close, = got["close"]
    registrations = candidates("registration..Registration", [145])
    errors = candidates("io..error..Error", [206])
    deregister = candidates("deregister_source", [384, 385])
    optional = [exact(u) for u in (0x15ac390, 0x174e7e0, 0x2ab8760)]
    events = [exact(ref(u, 8)) for u in optional]
    message, location = [ref(events[1], p) for p in (104, 111)]
    require([message, location, expect] == [ref(events[2], p) for p in (104, 111, 122)]
            == [ref(events[0], p) for p in (111, 118, 129)], "expect context")
    groups = [registrations, errors, deregister, events, [message, location], [close, panic, expect]]
    options = {x: group for group in groups for x in group}
    packed, records, alternatives = bytearray(), [], []
    for va in sorted(held):
        end, fde = frames[va]
        require(not any(u < end and v["end"] > va for u, v in old.items()), "overlap")
        number, section, role = jobs[va]
        obj = objects[number]
        code = obj.get_section(section)
        name = code.name.removeprefix(".text.")
        raw = code.data()
        require(role in name and code["sh_flags"] & 4 and len(raw) == end-va, "compiler section")
        if role == "connect_mio":
            sibling = nearest(va, optional)
            event = exact(ref(sibling, 8))
            registration = exact(ref(sibling, 37))
            require(registration == ref(sibling, 62) and registration in registrations, "registration")
            roles = [event, close, registration, close, close, registration, unwind, panic]
        else:
            dereg, error, registration = [exact(nearest(va, family)) for family in (deregister, errors, registrations)]
            roles = [dereg, error, close, close, registration, message, location, expect,
                     close, close, registration, unwind, panic]
        relocations = obj.get_section_by_name(".rela"+code.name)
        require(relocations["sh_info"] == section, "relocation section")
        symbols = obj.get_section(relocations["sh_link"])
        fields = []
        for rel, dst in zip(relocations.iter_relocations(), roles, strict=True):
            sym = symbols.get_symbol(rel["r_info_sym"])
            label = sym.name or obj.get_section(sym["st_shndx"]).name
            require(rel["r_info_type"] in (2, 4, 9) and rel["r_addend"] == -4, "PC-relative")
            fields.append([rel["r_offset"], rel["r_info_type"], label, dst, rel["r_addend"]])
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
        build.update(unit=paths[number], section_index=section)
        item = dict(start=va, end=end, length=len(raw), fde=fde, builds=[build], sha256=digest(image),
                    offset=len(packed), unlinked_sha256=digest(raw),
                    before_raw_equal_bytes=sum(a == b for a, b in zip(raw, image)),
                    id=f"node115-tokio-socket-helpers-{va:x}", status="new", component="foundation",
                    dependency="rust-core")
        records.append(item)
        packed.extend(image)
    report = dict(target_sha256=TARGET, registry_sha256=WINDOWS, pins=PINS, records=records,
                  sources=SOURCE, alternatives=alternatives, code_bytes=len(packed), code_sha256=digest(packed))
    return {"linked-code.bin": packed,
            "linked-comparison.json": (json.dumps(report, separators=(",", ":"), sort_keys=True)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", type=Path, required=True)
    parser.add_argument("--source-root", type=Path, default=ROOT)
    parser.add_argument("--input-root", type=Path, default=Path("."))
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for path, content in rebuild(args).items():
        if args.output_dir:
            (args.output_dir/path).write_bytes(content)
        else:
            require((HERE/path).read_bytes() == content, "changed "+path)
        print(digest(content), path)

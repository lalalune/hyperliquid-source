"""Resolve eleven Tokio runtime helper FDEs from saved compiler objects."""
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


PROBE = "research/work-items/RE-002-node115-tokio-runtime-link/"
SOURCE = {
    "compile.sh": "f78eaf64574fcb78c15205a9735f11de69217705dc91456611ff040d5e09a1be",
    "probe/Cargo.toml": "071739f83df8c7b2415052c4eea65a22aa7bea89a403a327c539cbe940b7a8a7",
    "probe/Cargo.lock": "7d3680060754d3b9a01b74776e783735ea40f9cd25d6fcdcd687cc0f263626a5",
    "probe/src/main.rs": "22c8891a77f30a99dc66ccf5f2420d1f7b2a4983c3cc255ff839948898dfbf3e",
}
PREFIX = "parkprobe-7465b7e0061edb7a."
TOKIO = PREFIX+"tokio-93cf64941458883d.tokio.eb48ed9dd5e9a63-cgu."
PINS = {
    PREFIX+"parkprobe.f5cf38ed90d44616-cgu.1.rcgu.o": "ab6b7074245c07688681b08ffd8cb66d1980b384b1406787574cc3adb3345f09",
    TOKIO+"03.rcgu.o.rcgu.o": "b69d96e9752b90c891abb1607650377c74f9198d2a963822471b8a2029a201c0",
    TOKIO+"07.rcgu.o.rcgu.o": "3619c2af0ffc10f8cad6f4f67f8be75c7415cb16108557a192f505933058e9d0",
    TOKIO+"09.rcgu.o.rcgu.o": "b4a44143d87aa76a45db1c7f718c3b2b6afe08d82bea1b8b9a9436cc9302879f",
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
        checked(ROOT/PROBE/path, expected)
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


    jobs = {}
    for group, addresses in [
            ((1, 18, "EnterGuard"), [0x15df220, 0x2ab87b0, 0x2abcb20]),
            ((1, 27, "scheduler..Handle"), [0x15e0140, 0x2ac0fb0]),
            ((2, 124, "Weak"), [0x15cb360, 0x2b41b50, 0x5a8d2d0]),
            ((3, 21, "Notified"), [0x152b580, 0x24b2580]),
            ((0, 28, "driver..Driver"), [0x2abfd20])]:
        jobs.update(dict.fromkeys(addresses, group))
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

    tls = relative(0x5cf1960)
    local = exact(0x5ce1f50)
    arc_a, arc_b = relative(0x5ce8da0), relative(0x5ce86d0)
    panic = relative(0x1680cab)
    unwind = ref(exact(0x5cef850), 126)
    free = relative(0x635de30)
    first, second = relative(0x5ce9190), relative(0x5ce8560)
    close, = got["close"]
    guard = exact(0x5cdd3c0)
    require([ref(guard, p) for p in (14, 22, 65, 90, 117, 123)]
            == [tls, local, arc_a, arc_b, unwind, panic], "guard")
    handles = [ref(0x15d6fd0, 4573), ref(0x2ae1690, 3773)]
    require(handles[0] == ref(0x15d6fd0, 5171) and handles == [0x15e0140, 0x2ac0fb0], "handle sites")
    cleanup = exact(0x5ce0da0)
    message, location, abort = [ref(cleanup, p) for p in (82, 89, 100)]
    tasks = [exact(ref(0x15dad40, 262)), exact(ref(0x2cd06c0, 508))]
    require(tasks[0] == ref(0x15e6140, 196) and tasks[1] == ref(0x2cd0910, 508), "task calls")
    groups = [handles+[ref(guard, 109)], tasks+[ref(cleanup, 141)], [first, second, free, close],
              [arc_a, arc_b, panic, tls, abort], [local, unwind], [message, location]]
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
        if role == "EnterGuard":
            handle = min(handles, key=lambda x: abs(x-va))
            roles = [tls, local, arc_a, arc_b, handle, unwind, panic]
        elif role == "scheduler..Handle":
            roles = [arc_a, arc_b]
        elif role == "Weak":
            roles = [free]
        elif role == "Notified":
            task = min(tasks, key=lambda x: abs(x-va))
            roles = [message, location, abort, task, unwind, panic]
        else:
            roles = [first, free, close, second, free, free, unwind]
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
                    id=f"node115-tokio-runtime-helpers-{va:x}", status="new", component="foundation",
                    dependency="rust-alloc" if role == "Weak" else "rust-core")
        records.append(item)
        packed.extend(image)
    report = dict(target_sha256=TARGET, registry_sha256=WINDOWS, pins=PINS, records=records,
                  sources=SOURCE, alternatives=alternatives, code_bytes=len(packed), code_sha256=digest(packed))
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

"""Reconstruct TCP stream and Arc cleanup from archived compiler sections."""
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
BASE = "research/work-items/RE-012-node115-tcp-stream-polls/"
PINS = {
    BASE+"records.json": "e0cecbe78d66f7e00341b4a7846f58a9693cb11a844ee3f4ac5d4d18d1dc67e2",
    BASE+"rebuilt.hex": "fa42e2b38d2a57fe1300595f36099d6488ccaf747082ad7821a1b8498a3a317e",
}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(data):
    return sha256(data).hexdigest()


def checked(path, expected):
    data = path.read_bytes()
    require(digest(data) == expected, str(path))
    return data


def pc(code, va, p):
    return va+p+4+struct.unpack_from("<i", code, p)[0]


def apply(raw, va, fields):
    image = bytearray(raw)
    for p, k, _, dst, add in fields:
        require(not any(image[p:p+4]), "operand")
        struct.pack_into("<i", image, p, dst+add-va-p)
    return bytes(image)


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

    inputs = {key: checked(args.input_root/key, value) for key, value in PINS.items()}
    table = BASE+"records.json"
    source = BASE+"rebuilt.hex"
    payload = bytes.fromhex(inputs[source].decode())
    doc = json.loads(inputs[table])
    require(doc["target_sha256"] == TARGET, "target")
    rows = doc["records"]

    def compiler(i):
        r = rows[i]
        start, n = r["source_offset"], r["source_size"]
        raw = payload[start:start+n]
        require(len(raw) == n and digest(raw) == r["source_body_sha256"], "compiler image")
        return raw

    def job(i):
        r = rows[i]
        raw = compiler(i)
        va = r["start"]
        require(frames[va][0] == r["end"] == va+len(raw), "full extent")
        rel = dict(path=table, pointer=["records", i, "relocations"])
        src = dict(path=source, encoding="hex", offset=r["source_offset"], body_sha256=digest(raw))
        row = dict(id="node115-tcp-"+format(va, "x"), target_body_sha256=r["target_body_sha256"],
                   source=src, relocations=rel, component="transport",
                   dependency="rust-alloc" if i == 12 else "rust-core")
        refs = [(f["offset"], f["kind"], f["addend"]) for f in r["relocations"]]
        require(all(k in (4, 9) and a == -4 and raw[p:p+4] == bytes(4) for p, k, a in refs),
                "unlinked fields")
        return row, raw, refs, r["symbol"]

    indices = [8, 9, 10, 12]
    jobs = {rows[i]["start"]: job(i) for i in indices}
    stream, compression, traffic, release = jobs

    def operand(v, p):
        require(v not in jobs, "measured witness")
        return pc(read(v), v, p)

    symbols = elf.get_section_by_name(".dynsym")
    dynamic = list(struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()))

    def imported(name):
        got, = [p for p, info, a in dynamic if info & 0xffffffff == 6
                and symbols.get_symbol(info >> 32).name == name]
        return got

    close, epoll = imported("close"), imported("epoll_ctl")
    require({operand(0x4783540, p) for p in (59, 91)} == {close}, "close witnesses")
    common = {operand(0x26a05f0, p) for p in (35, 52)}

    # Look for the callee bodies without reading any of the four measured FDEs.
    local = {}
    for u in frames:
        if u >> 16 != stream >> 16 or u in jobs:
            continue
        b = read(u)
        local[u] = [operand(u, m.end()) for m in re.finditer(rb"\xff[\x15\x25]", b)
                    if m.end()+4 <= len(b)]
    poll, = [u for u, ds in local.items() if epoll in ds and ds.count(close) == 2]
    scheduled = operand(poll, 456)
    registration, = [u for u, ds in local.items() if common.issubset(ds) and ds.count(scheduled) == 2]
    for u, i in [(poll, 37), (registration, 38)]:
        require(rows[i]["start"] == u and digest(read(u)) == rows[i]["target_body_sha256"], "callee")

    def allocations(getter):
        # mov edi, size followed by call [rip + allocator]
        matches = list(re.finditer(rb"\xbf(.\x00\x00\x00)\xff\x15", read(getter), re.S))
        allocator, = {operand(getter, m.end()) for m in matches}
        return dict(getter=getter, allocator=allocator, sizes=[m.group(1)[0] for m in matches],
                    offsets=[m.end() for m in matches])

    layouts = {compression: allocations(rows[34]["start"]), traffic: allocations(rows[33]["start"])}
    slots = {}
    for i in (11, 12):
        raw = compiler(i)
        require(raw[16] == 0xbe and "9drop_slow" in rows[i]["symbol"], "release shape")
        size = struct.unpack_from("<I", raw, 17)[0]
        got, = [p for p, info, a in dynamic if info == 8 and a == rows[i]["start"]]
        slots[size] = got
    require({operand(u, q) for u, q in [(0x4781450, 976), (0x4781450, 998),
                                        (0x4785a10, 934), (0x4785a10, 961)]} == {slots[24]},
            "cleanup witnesses")
    proof = dict(close=close, epoll_ctl=epoll, scheduler_drop=sorted(common), scheduled_io=scheduled,
                 poll=poll, registration=registration, layouts=layouts, slots=slots)
    records, predictions, alternatives, packed = [], [], [], bytearray()
    for va, (row, raw, refs, name) in sorted(jobs.items()):
        support, wrong_choices, plan = [], [], []
        if va == release:
            support.append([25, [[0x5cff6a0, 25], [0x14d4a80, 92], [0x16f3020, 94]]])
        else:
            support.extend([[refs[-2][0], [[0x4784d00, 269]]], [refs[-1][0], [[0x4784d00, 275]]]])
            if va == stream:
                plan = [poll, close, registration, close, registration]
                wrong_choices = [(refs[j][0], registration if j == 0 else poll) for j in (0, 2, 4)]
            else:
                sizes = layouts[va]["sizes"]
                require(len(sizes) == 3, "three counters")
                for j, index in enumerate((0, 1, 2, 1, 2)):
                    target_slot = slots[sizes[index]]
                    plan.append(target_slot)
                    wrong_choices.append((refs[j][0], next(s for s in slots.values() if s != target_slot)))
        for p, sites in support:
            dst, = {operand(u, q) for u, q in sites}
            plan.append(dst)
        fields = [[p, k, None, dst, a] for (p, k, a), dst in zip(refs, plan, strict=True)]
        witness = dict(start=va, support=support)
        predictions.append(witness)
        image = apply(raw, va, fields)
        end, fde = frames[va]
        target = read(va)
        require(image == target, "unmasked mismatch "+hex(va))
        require(digest(image) == row["target_body_sha256"], "target digest")
        controls = []
        for i, field in enumerate(fields):
            trial = [r.copy() for r in fields]
            trial[i][3] += 8
            wrong = apply(raw, va, trial)
            require(wrong != target, "shift")
            controls.append([field[0], digest(wrong), sum(a != b for a, b in zip(target, wrong))])
        for key, other in wrong_choices:
            trial = [r.copy() for r in fields]
            j, = [j for j, field in enumerate(fields) if field[0] == key]
            trial[j][3] = other
            wrong = apply(raw, va, trial)
            require(wrong != target, "other destination")
            alternatives.append([va, key, other, digest(wrong), sum(a != b for a, b in zip(target, wrong))])
        build = dict(source=row["source"], relocations=row["relocations"], symbol=name, fields=fields,
                     controls=controls, control_offset=controls[0][0], control_sha256=controls[0][1])
        info = dict(start=va, end=end, length=end-va, fde=fde, component=row["component"],
                    dependency=row["dependency"], builds=[build], unlinked_sha256=digest(raw),
                    sha256=digest(image), offset=len(packed),
                    before_raw_equal_bytes=sum(a == b for a, b in zip(raw, target)))
        info.update(id=row["id"], status="upgrade", prior_sha256=digest(raw))
        records.append(info)
        packed.extend(image)
    report = dict(target_sha256=TARGET, pins=PINS, proof=proof,
                  records=records, predictions=predictions, alternatives=alternatives,
                  code_bytes=len(packed), code_sha256=digest(packed))
    return {"linked-code.bin": packed,
            "linked-comparison.json": (json.dumps(report, separators=(",", ":"), sort_keys=True)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-root", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for path, content in rebuild(args).items():
        if args.output_dir:
            (args.output_dir/path).write_bytes(content)
        else:
            require((HERE/path).read_bytes() == content, "changed "+path)
        print(digest(content), path)

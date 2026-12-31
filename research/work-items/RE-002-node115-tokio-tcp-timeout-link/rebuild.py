"""Reconstruct TCP read timeout and thread-local cleanup from archived compiler sections."""
from hashlib import sha256
import argparse
import io
import json
from pathlib import Path
import re
import struct
import subprocess

import capstone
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
        if k == 22:
            require(image[p-3:p].hex() == "4c8b3d", "GOTTPOFF load")
            image[p-3:p] = bytes.fromhex("49c7c7")
            struct.pack_into("<i", image, p, dst)
        else:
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
                   dependency="rust-std" if i == 7 else "vendored-crates")
        refs = [(f["offset"], f["kind"], f["addend"]) for f in r["relocations"]]
        require(all(k in (2, 4, 9, 22) and a == -4 and raw[p:p+4] == bytes(4) for p, k, a in refs),
                "unlinked fields")
        return row, raw, refs, r["symbol"]

    jobs = {rows[i]["start"]: job(i) for i in (7, 2)}
    destroy, timeout = jobs

    def operand(v, p):
        require(v not in jobs, "measured witness")
        return pc(read(v), v, p)

    # Search for complete guards with a direct diagnostic reference.
    message = b"fatal runtime error: thread local panicked on drop, aborting"
    guards = []
    for u, (end, _) in sorted(frames.items()):
        if end-u != 37 or u in jobs or read(u)[1:4] != b"\x48\x8d\x35":
            continue
        literal = operand(u, 4)
        if data[literal:literal+len(message)] == message:
            guards.append(u)
    guard = max(v for v in guards if v < destroy)

    tls, = [s for s in elf.iter_segments() if s["p_type"] == "PT_TLS"]
    init = bytearray(80)
    init[8] = init[70] = 2
    tdata = elf.get_section_by_name(".tdata").data()
    matches = [j for j in range(0, len(tdata)-79, 8) if tdata[j:j+80] == init]
    offset, = matches
    align = tls["p_align"]
    distance = offset-((tls["p_memsz"]+align-1)//align*align)
    peers = [(0x2b69280, 29), (0x2b69af0, 28), (0x2b69d20, 31)]
    require({struct.unpack_from("<i", read(u), p)[0] for u, p in peers} == {distance}, "TLS")

    # Require four different states at instruction boundaries of the unlinked function.
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    raw = compiler(2)
    heads = {ins.address for ins in decoder.disasm(raw, timeout)}
    rodata = elf.get_section_by_name(".rodata")
    blob = rodata.data()
    candidates = []
    for i, (first,) in enumerate(struct.iter_unpack("<i", blob)):
        address = rodata["sh_addr"]+4*i
        if address+first not in heads or 4*i+16 > len(blob):
            continue
        edges = [address+d for d in struct.unpack_from("<4i", blob, 4*i)]
        if len(set(edges)) == 4 and set(edges) <= heads:
            candidates.append([address, edges])
    (jump, states), = candidates
    proof = dict(guards=guards, guard=guard, tls=distance, initializer=offset, tls_sites=peers,
                 jump=jump, states=states)

    src = 0x2b780d0
    timeout_sites = {
        52: [[0x2b69280, 65], [0x2b69af0, 65], [0x2b69d20, 66]],
        58: [[0x2b69280, 71], [0x2b69af0, 71], [0x2b69d20, 72]],
        371: [[0x2b69280, 1298], [0x2b69af0, 275]],
    }
    for p, q in [(236, 201), (287, 242), (303, 258), (314, 269), (414, 386), (420, 392),
                 (429, 427), (435, 433), (442, 442), (448, 448)]:
        timeout_sites[p] = [[src, q]]
    for p in (463, 478, 493):
        timeout_sites[p] = [[src, q] for q in (467, 479, 496, 513)]
    destroy_sites = {35: [[0x4783c50, 33], [0x15b6cc0, 35]],
                     52: [[0x4783c50, 50], [0x15b6cc0, 52]],
                     67: [[0x4784d00, 275], [0x15b6cc0, 67]]}
    records, predictions, alternatives, packed = [], [], [], bytearray()
    for va, (row, raw, refs, name) in sorted(jobs.items()):
        if va == destroy:
            support = destroy_sites
            targets = {59: guard}
            wrong_choices = [(59, d) for d in guards if d != guard]
        else:
            support = timeout_sites
            targets = {17: distance, 103: jump}
            wrong_choices = [(52, 0x15b6cc0), (103, operand(src, 100)),
                             (429, operand(src, 401)), (442, operand(src, 414))]
        for p, sites in support.items():
            dst, = {operand(u, q) for u, q in sites}
            targets[p] = dst
        fields = [[p, k, None, targets[p], a] for p, k, a in refs]
        require(set(targets) == {p for p, _, _ in refs}, "complete placements")
        witness = dict(start=va, support=sorted(support.items()))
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

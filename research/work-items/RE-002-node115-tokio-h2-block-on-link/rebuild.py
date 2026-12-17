"""Resolve Tokio CachedParkThread block_on."""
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
            # Static TLS relaxation. The GOT reference vanishes and the
            # original register is retained in the LEA or MOV-immediate form.
            rex, opcode, modrm = image[p-3:p]
            require(add == -4 and modrm & 0xc7 == 5 and rex in (0x48, 0x4c), "TLS encoding")
            reg = (modrm >> 3) & 7
            if opcode == 3:
                require(rex == 0x48 and reg == 0, "add into rax")
                image[p-3:p] = bytes([rex, 0x8d, 0x80])
            else:
                require(opcode == 0x8b, "mov")
                image[p-3:p] = bytes([0x48+((rex >> 2) & 1), 0xc7, 0xc0+reg])
            struct.pack_into("<i", image, p, dst)
        else:
            struct.pack_into("<i", image, p, dst+add if k == 23 else dst+add-va-p)
    return bytes(image)


def pc(code, va, p):
    return va+p+4+struct.unpack_from("<i", code, p)[0]


BASE = "research/work-items/"
H2 = BASE+"RE-002-i3929-http-h2-hyper-tls-census/"
PINS = {
    H2+"bodies.bin": "6f04ad87d502d202d4d65b22274b4fd73e9bd9cef1221cb4a4a6bf51925f3115",
    H2+"census.json": "c4bf59fa426e98b4fca326025eb0c74034412519d3342631cb106dc991f2dd10",
}
WINDOWS = "e3b7c493a099c0cf5600f5f21ea7d473040311eb62330a8b8980fccadca540a6"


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


    target_fdes = files[H2+"census.json"]["records"]
    jobs = {target_fdes[i]["start"]: (H2, i)
            for i in [26]}
    held = set(jobs)

    def ref(u, p):
        require(u not in held, "held-out source")
        return pc(read(u), u, p)

    def resolve(slot):
        u = dynamic[slot]
        if u in held:
            return u
        if len(read(u)) == 5 and read(u)[0] == 0xe9:
            return ref(u, 1)
        return u

    caller, peer, join = 0x15d6fd0, 0x5cfd6a0, 0x158cdc0
    sole, = held
    require(ref(caller, 2503) == sole, "block_on caller")
    tls, context = [struct.unpack_from("<i", read(peer), p)[0] for p in (26, 123)]
    require(tls == struct.unpack_from("<i", read(peer), 447)[0] ==
            struct.unpack_from("<i", read(join), 32)[0], "park thread")
    require(context == struct.unpack_from("<i", read(peer), 135)[0], "runtime context")
    parked = ref(join, 89)
    require(parked == ref(0x2b149d0, 164), "park metadata")
    init, register = ref(join, 287), ref(join, 293)
    cleanup = ref(peer, 170)
    require(register == ref(peer, 176) == ref(peer, 284) and cleanup == ref(peer, 278), "registration")
    poll, destroy = ref(0x2cde430, 89), ref(caller, 3389)
    require(len(read(poll)) == 1491 and len(read(destroy)) == 8235, "local helpers")
    park, leave = ref(peer, 342), ref(peer, 357)
    require(leave == ref(peer, 457) == ref(join, 6449) and park == ref(join, 6429), "park calls")
    diagnostics = [ref(join, p) for p in (7103, 7110, 7117, 7133)]
    require(diagnostics == [ref(0x2b149d0, p) for p in (512, 519, 526, 542)], "diagnostics")
    path = b"/home/ubuntu/hl/code_Mainnet/z_vendor/tokio/src/runtime/park.rs"
    require(data[dynamic[diagnostics[2]]:dynamic[diagnostics[2]]+len(path)] == path, "park source location")
    release = ref(caller, 3408)
    require(release == ref(caller, 4541) == ref(join, 9141), "release")
    unwind, panic = ref(peer, 522), ref(peer, 528)
    require(panic == ref(peer, 534) and dynamic[panic] == 0x1680cab, "panic")
    roles = {sole: [tls, tls, parked, context, context, init, register, poll, destroy, cleanup, register,
                    tls, park, leave, *diagnostics, tls, leave, release, unwind, panic, panic]}
    options = {v: group for group in [[tls, context, -0x460], [parked, *diagnostics[:3]],
                                       [register, release, panic, diagnostics[3]],
                                       [init, cleanup, poll, destroy, park, leave, unwind]] for v in group}
    uses = dict(caller=caller, peer=peer, join=join, diagnostics=diagnostics)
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
                "16CachedParkThread8block_on" in orig["source_symbol"], "source")
        raw = files[group+"bodies.bin"][orig["source_offset"]:orig["source_offset"]+end-va]
        require(digest(raw) == orig["source_body_sha256"], "raw digest")
        refs = orig["relocations"]
        fields = [[r["offset"], r["kind"], None, dest, r["addend"]]
                  for r, dest in zip(refs, roles[va], strict=True)]
        pending = {x["offset"] for x in lookup(row["relocations"])}
        placed = [field for field in fields if field[0] not in pending]
        require(apply(raw, va, placed) == prior, "prior placements")
        require(not placed and row["relocations"]["pointer"] == ["records", index, "relocations"], "lineage")
        name = orig["source_symbol"]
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

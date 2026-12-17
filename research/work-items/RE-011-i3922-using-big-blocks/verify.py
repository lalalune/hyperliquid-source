"""RE-011 #3922. Check the Alloy-backed address reader, its call sites and unwind."""
import argparse
import json
import subprocess
import struct
import sys
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "research/work-items/RE-002-node115-elf-json-struct-readers"))
sys.path.insert(0, str(ROOT / "tools"))
import replay as readers
import unwind_compare_115 as unwind
from replay import require, digest

A = 0x1F2AB10
DECODER = 0x298D2F0
ROLE = "<FixedBytes<20: usize> as Deserialize>::deserialize::<&mut Deserializer<StrRead>>"
RECORDS = HERE / "records.json"
BODIES = HERE / "bodies.bin"



def extract(directory):
    objects = directory / "objects"
    rows = list(readers.Objects(objects).functions())
    model, = [m for m in rows if readers.stated(m["role"]) == A]
    support = [m for m in rows if m["role"] in readers.names_of(model)]
    models = [model, *sorted(support, key=lambda m: json.dumps(m, sort_keys=True))]
    require(not any("unread" in f for m in models for f in m["fields"]), "unread data")
    samples = {hex(a): [len(m["body"])//2, digest(bytes.fromhex(m["body"]))]
               for m in rows if (a := readers.stated(m["role"])) and a != A}
    child, = [m for m in rows if m["role"] == ROLE]
    samples[hex(DECODER)] = [len(child["body"])//2, digest(bytes.fromhex(child["body"]))]
    frames = []
    for path in objects.glob("*.o"):
        data = path.read_bytes()
        if b"at_1f2ab10" not in data:
            continue
        obj = unwind.Object(data)
        for names, section, offset, size in obj.functions():
            for name in names:
                if "18deserialize_struct" in name and "at_1f2ab10" in name:
                    body, fields = obj.body(section, offset, size)
                    require(body.hex() == model["body"], "frame/symbol")
                    frames.append((name, obj.frame(section, offset)))
    (symbol, frame), = frames
    target = unwind.load_target()
    want = target.frame(A)
    require(not unwind.differences(frame, want) and frame["sites"] == want["sites"]
            and frame["filters"] == want["filters"], "exception metadata")
    require(unwind.differences(dict(frame, range=len(body)-1), want) == ["range"], "short FDE")
    symbol = subprocess.check_output(["c++filt", "-i", "-s", "rust", symbol], text=True).strip()
    require("at_1f2ab10::ParamsObject" in symbol, "demangled visitor")
    info = dict(symbol=symbol, fde=want["fde"], cie=want["cie_va"], lsda=want["lsda_va"],
                sites=want["sites"], filters=want["filters"],
                common={k: frame[k].hex() if isinstance(frame[k], bytes) else frame[k] for k in unwind.FIELDS})
    return models, samples, json.loads(json.dumps(info))


def direct(image, start, dest, count):
    cs = Cs(CS_ARCH_X86, CS_MODE_64)
    cs.detail = True
    code = image.read(start, image.fdes[start] - start, ".text")
    sites = [i.address for i in cs.disasm(code, start) if i.mnemonic == "call"
             and i.operands[0].type == X86_OP_IMM and i.operands[0].imm == dest]
    require(len(sites) == count, f"{start:#x} -> {dest:#x}: {sites}")
    return sites


def compare(models, samples, frame):
    image = readers.Image()
    code = image.read(A, image.fdes[A]-A, ".text")
    m = models[0]
    require(len(code) == len(m["body"])//2 == 1712, "FDE")
    require(all(f["kind"] in (2, 4, 9) and f["addend"] == -4 for f in m["fields"]), "mask")
    want = unwind.load_target().frame(A)
    common = {k: want[k].hex() if isinstance(want[k], bytes) else want[k] for k in unwind.FIELDS}
    expected = dict(fde=want["fde"], cie=want["cie_va"], lsda=want["lsda_va"],
                    sites=want["sites"], filters=want["filters"], common=common)
    require({k: frame[k] for k in expected} == json.loads(json.dumps(expected)), "target unwind")
    readers.EARLIER.clear()
    require(readers.match(m, code, A, image) is not None, "unadjusted panic locations")
    proof = readers.replay([dict(m, kind="first") for m in models])
    row, = proof["records"]
    require(row["start"] == A and row["title"] == "struct ParamsObject", "reader")
    edges = readers.match(m, code, A, image)
    def bound(calls):
        return calls and [dest for role, dest in calls if role == ROLE] == [DECODER]*2
    require(bound(edges), "decoder bindings")
    wrong = bytearray(code)
    off = next(f["offset"] for f in m["fields"] if f.get("role") == ROLE)
    struct.pack_into("<i", wrong, off, 0x26E9E00 - (A + off + 4))
    require(readers.maps.same(m, wrong) and not bound(readers.match(m, wrong, A, image)),
            "redirected to valid number decoder")
    locations = []
    for f in m["fields"]:
        if "location" in f:
            at = A + f["offset"] + 4 + struct.unpack_from("<i", code, f["offset"])[0]
            line, column = struct.unpack("<II", image.read(at+16, 8, ".data.rel.ro"))
            path, expected_line, expected_column = f["location"]
            require((line, column) == (expected_line, expected_column), "panic coordinates")
            require(not readers.located([path, line+1, column], at, image), "off-by-one panic line")
            locations.append([at, f["location"], line, column])
    require(len(locations) == 5, "panic references")
    body = bytes.fromhex(m["body"])
    row.update(poll_calls=direct(image, 0x2cff780, 0x1d73eb0, 1),
               wrapper_calls=direct(image, 0x1d73eb0, A, 1),
               field_calls=direct(image, A, DECODER, 2), locations=locations,
               differences=[i for i,(x,y) in enumerate(zip(body, code)) if x != y])
    for value in [b"address", b"missing field", b"duplicate field"]:
        f = next(f for f in m["fields"] if value in bytes.fromhex(f.get("bytes", "")))
        shifted = bytearray(code)
        shifted[f["offset"]] ^= 1
        require(readers.match(m, shifted, A, image) is None, "changed constant address")
    require(not readers.maps.same(m, code[:-1]), "short body")
    require(not readers.maps.same(m, bytes([code[0]^1])+code[1:]), "opcode")
    require(not readers.maps.same(dict(m, fields=m["fields"][1:]), code), "missing relocation")
    proof.update(other_builds=samples, unwind=frame)
    print(readers.SHA, "eth_usingBigBlocks", hex(A), hex(row["end"]), len(code),
          row["raw_equal"], len(m["fields"]), row["outside"], "controls passed")
    for k in ("poll_calls", "wrapper_calls", "field_calls"):
        print(k, *map(hex, row[k]))
    print("FDE", hex(frame["fde"]), "LSDA", hex(frame["lsda"]), "sites", len(frame["sites"]))
    for at, (path, line, col), _, _ in locations:
        print("panic", hex(at), path, line, col, "equal")
    for key, (n, h) in sorted(samples.items()):
        a = int(key, 16)
        print("unclaimed", key, n, image.fdes[a]-a, h)
    return proof


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", type=Path, nargs="*")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if args.builds:
        models, samples, frame = extract(args.builds[0])
        for d in args.builds[1:]:
            require(extract(d) == (models, samples, frame), "build drift")
    else:
        doc = json.loads(RECORDS.read_bytes())
        models, samples, frame = doc["models"], doc["other_builds"], doc["unwind"]
    proof = compare(models, samples, frame)
    binary = readers.image_of(models)
    if args.write:
        require(len({d.resolve() for d in args.builds}) == 2, "two builds")
        RECORDS.write_text(json.dumps(proof, separators=(",", ":"))+"\n")
        BODIES.write_bytes(binary)
    require(proof == json.loads(RECORDS.read_bytes()) and binary == BODIES.read_bytes(), "packet drift")

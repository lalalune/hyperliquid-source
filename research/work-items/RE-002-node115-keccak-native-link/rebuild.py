"""Compare the full CRYPTOGAMS x86-64 Keccak text section and selected unwind records."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import tempfile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections, unwind_index

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CRATE = "471668161349031e3d415412f996b030c477488eec267cc3cadae3d06c0a367f"
TEXT_VA = 0x633a000
CIE_VA = 0xca6ed8


def digest(data):
    return hashlib.sha256(data).hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def section(image, name):
    row, = (r for r in sections(image) if r["name"] == name)
    return row["address"], image[row["offset"]:row["offset"] + row["size"]]


def compile_and_link(args, assembly):
    obj = assembly.with_suffix(".o")
    output = assembly.with_suffix(".elf")
    subprocess.run([args.cc, "-DSHA3_absorb=KECCAK_ASM_SHA3_absorb",
                    "-DSHA3_squeeze=KECCAK_ASM_SHA3_squeeze", "-c", assembly, "-o", obj], check=True)
    subprocess.run([args.ld, f"-Ttext={TEXT_VA:#x}", "-e", "KeccakF1600", obj, "-o", output], check=True)
    va, body = section(output.read_bytes(), ".text")
    require(va == TEXT_VA, "text placement")
    return obj.read_bytes(), body


def check_unwind(node, obj, records):
    _, src = section(obj, ".eh_frame")
    _, rela = section(obj, ".rela.eh_frame")
    eh_va, target = section(node, ".eh_frame")
    cie_size = 4 + struct.unpack_from("<I", src)[0]
    cie_at = CIE_VA - eh_va
    require(src[:cie_size] == target[cie_at:cie_at + cie_size], "shared CIE mismatch")
    entries = list(struct.iter_unpack("<QQq", rela))
    _, index = unwind_index(node)
    fdes = {entry['start']: entry['fde'] for entry in index}
    require(len(entries) == len(records) == 4, "four FDE relocations required")
    rows = []
    for (field, info, addend), record in zip(entries, records):
        fde_va = fdes[record['start']]
        pos = field - 8
        length, cie_distance = struct.unpack_from("<II", src, pos)
        require(info & 0xffffffff == 2 and field >= 8 and cie_distance == pos + 4,
                "expected PC32 FDE field and first source CIE")
        require(TEXT_VA + addend == record["start"], "FDE symbol offset")
        built = bytearray(src[pos:pos + 4 + length])
        require(struct.unpack_from("<I", built, 12)[0] == record["end"] - record["start"], "FDE range")
        struct.pack_into("<Ii", built, 4, fde_va + 4 - CIE_VA, TEXT_VA + addend - (fde_va + 8))
        at = fde_va - eh_va
        require(built == target[at:at + len(built)], "placed FDE mismatch")
        rows.append(dict(va=fde_va, length=len(built), sha256=digest(built)))
    return dict(cie_va=CIE_VA, cie_length=cie_size, cie_sha256=digest(src[:cie_size]), fdes=rows)


def rebuild(args, scratch):
    node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(node) == TARGET and digest(args.crate.read_bytes()) == CRATE, "input checksum")
    with tarfile.open(args.crate, "r:gz") as crate:
        for name in ("keccak1600-x86_64.pl", "x86_64-xlate.pl"):
            (scratch / name).write_bytes(crate.extractfile("sha3-asm-0.1.9/cryptogams/x86_64/" + name).read())
    generated = scratch / "keccak.S"
    subprocess.run(["perl", scratch / "keccak1600-x86_64.pl", "elf", generated], check=True)
    obj, linked = compile_and_link(args, generated)
    va, text = section(node, ".text")
    target = text[TEXT_VA - va:TEXT_VA - va + len(linked)]
    require(linked == target, "raw whole-section mismatch")
    _, original = section(obj, ".text")
    _, rela = section(obj, ".rela.text")
    field, info, addend = struct.unpack("<QQq", rela)
    require((field, info & 0xffffffff, addend) == (0x4a6, 4, -4), "PLT32 call relocation")
    require(linked[field - 1] == 0xe8 and
            field + 4 + struct.unpack_from("<i", linked, field)[0] == 0x2e0, "squeeze call target")
    prior = PACKET.parent / "RE-002-node115-native-libs-wave2-census/census.json"
    rows = sorted((r for r in json.loads(prior.read_bytes())["records"] if r["crate"] == "sha3-asm"),
                  key=lambda r: r["start"])
    records = []
    for r in rows:
        lo, hi = r["start"] - TEXT_VA, r["end"] - TEXT_VA
        require(digest(original[lo:hi]) == r["source_body_sha256"] and
                digest(linked[lo:hi]) == r["target_body_sha256"], r["symbol"])
        records.append(dict(id=r["id"], symbol=r["symbol"], start=r["start"], end=r["end"],
                            offset=lo, sha256=digest(linked[lo:hi])))
    require(len(linked) == 1613, "complete object extent")
    negatives = []
    for name, before, after in [
        ("wrong-callee", "call\tKeccakF1600", "call\t__KeccakF1600"),
        ("wrong-round-constant", ".quad\t0x0000000000000001\n", ".quad\t0x0000000000000000\n"),
    ]:
        body = generated.read_text(encoding="utf-8")
        require(body.count(before) == 1, f"{name}: source control site")
        bad = scratch / (name + ".S")
        bad.write_text(body.replace(before, after), encoding="utf-8")
        _, mutated = compile_and_link(args, bad)
        require(len(mutated) == len(linked), "negative extent")
        diffs = [i for i, (a, b) in enumerate(zip(mutated, target)) if a != b]
        require(diffs and (set(diffs) <= set(range(field, field + 4)) if name == "wrong-callee"
                           else diffs == [0x540]), f"{name}: mismatches at {diffs}")
        negatives.append(dict(control=name, mismatch_offsets=diffs, sha256=digest(mutated)))
    report = dict(target_sha256=TARGET, crate_sha256=CRATE, generated_assembly_sha256=digest(generated.read_bytes()),
                  section_va=TEXT_VA, length=len(linked), raw_equal_bytes=len(linked),
                  before_raw_equal_bytes=sum(a == b for a, b in zip(original, target)), records=records,
                  unwind=check_unwind(node, obj, records), negatives=negatives)
    return {"linked-text.bin": linked, "linked-comparison.json": (json.dumps(report, indent=2) + "\n").encode()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("crate", type=Path)
    parser.add_argument("--cc", required=True)
    parser.add_argument("--ld", required=True)
    parser.add_argument("--output-dir", type=Path, help="Write instead of checking the retained outputs")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as work:
        results = rebuild(args, Path(work))
    for name, data in results.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require(data == (PACKET / name).read_bytes(), name + " changed")
        print(f"{digest(data)}  {name}")


if __name__ == "__main__":
    main()

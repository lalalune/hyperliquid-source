#!/usr/bin/env python3
"""Build sha3-asm 0.1.8 and 0.1.9 identically and compare both with node #115."""
import argparse
import hashlib
import json
from pathlib import Path
import platform
import struct
import subprocess
import sys
import tarfile
import tempfile
import tomllib

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TEXT_VA = 0x633A000
TEXT_LEN = 1613
VERSIONS = ("0.1.8", "0.1.9")
CRATE_SHA256 = {
    ("sha3-asm", "0.1.8"): "a6287fd675f713484342a89cbf0a386abef5f15919cfad607e5e1f19e1e15331",
    ("sha3-asm", "0.1.9"): "471668161349031e3d415412f996b030c477488eec267cc3cadae3d06c0a367f",
    ("keccak-asm", "0.1.8"): "dd5dc2c0d691cbf7595cde551ced329cca99c2387c2cbc97754c5d0cd045d3ee",
    ("keccak-asm", "0.1.9"): "f32890f646914a263e39064295005972f0e95b928254061b2aca98445f304ee9",
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def section(image, name):
    row, = (r for r in sections(image) if r["name"] == name)
    return row["address"], image[row["offset"]:row["offset"] + row["size"]]


def archive_member(archive, crate, version, member):
    with tarfile.open(archive, "r:gz") as tar:
        return tar.extractfile(f"{crate}-{version}/{member}").read()


def archive_metadata(archive, crate, version):
    expected = CRATE_SHA256[(crate, version)]
    require(digest(archive.read_bytes()) == expected, f"{crate} {version} archive digest")
    manifest = tomllib.loads(archive_member(archive, crate, version, "Cargo.toml").decode())
    vcs = json.loads(archive_member(archive, crate, version, ".cargo_vcs_info.json"))
    result = {
        "crate": crate,
        "version": version,
        "archive_sha256": expected,
        "vcs_commit": vcs["git"]["sha1"],
    }
    if crate == "keccak-asm":
        requirements = []

        def visit(value):
            if isinstance(value, dict):
                for key, child in value.items():
                    if key == "sha3-asm" and isinstance(child, dict) and "version" in child:
                        requirements.append(child["version"])
                    else:
                        visit(child)
            elif isinstance(value, list):
                for child in value:
                    visit(child)

        visit(manifest)
        require(len(set(requirements)) == 1 and requirements[0] == version,
                f"unexpected {crate} {version} sha3-asm dependency: {requirements}")
        result["sha3_asm_requirement"] = requirements[0]
    return result


def compile_and_link(cc, ld, assembly):
    obj = assembly.with_suffix(".o")
    output = assembly.with_suffix(".elf")
    subprocess.run([cc, "-DSHA3_absorb=KECCAK_ASM_SHA3_absorb",
                    "-DSHA3_squeeze=KECCAK_ASM_SHA3_squeeze", "-c", assembly, "-o", obj],
                   check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    subprocess.run([ld, f"-Ttext={TEXT_VA:#x}", "-e", "KeccakF1600", obj, "-o", output],
                   check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    va, body = section(output.read_bytes(), ".text")
    require(va == TEXT_VA and len(body) == TEXT_LEN, "linked text placement or extent")
    return obj.read_bytes(), body


def build_sha3(args, version, scratch, target):
    archive = args.sha3_asm_018 if version == "0.1.8" else args.sha3_asm_019
    metadata = archive_metadata(archive, "sha3-asm", version)
    work = scratch / version
    work.mkdir()
    generators = {}
    for name in ("keccak1600-x86_64.pl", "x86_64-xlate.pl"):
        data = archive_member(archive, "sha3-asm", version, "cryptogams/x86_64/" + name)
        generators[name] = digest(data)
        (work / name).write_bytes(data)
    generated = work / "keccak.S"
    subprocess.run(["perl", work / "keccak1600-x86_64.pl", "elf", generated],
                   check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    obj, linked = compile_and_link(args.cc, args.ld, generated)
    require(linked == target, f"sha3-asm {version} linked text differs from target")
    _, original = section(obj, ".text")
    _, rela = section(obj, ".rela.text")
    field, info, addend = struct.unpack("<QQq", rela)
    require((field, info & 0xFFFFFFFF, addend) == (0x4A6, 4, -4),
            f"sha3-asm {version} PLT32 call relocation")
    require(linked[field - 1] == 0xE8 and
            field + 4 + struct.unpack_from("<i", linked, field)[0] == 0x2E0,
            f"sha3-asm {version} squeeze call target")

    negatives = []
    for name, before, after in (
        ("wrong-callee", "call\tKeccakF1600", "call\t__KeccakF1600"),
        ("wrong-round-constant", ".quad\t0x0000000000000001\n", ".quad\t0x0000000000000000\n"),
    ):
        source = generated.read_text()
        require(source.count(before) == 1, f"{version} {name} source control site")
        mutated = work / (name + ".S")
        mutated.write_text(source.replace(before, after))
        _, bad = compile_and_link(args.cc, args.ld, mutated)
        differences = [i for i, (a, b) in enumerate(zip(bad, target)) if a != b]
        expected = [1190, 1191] if name == "wrong-callee" else [1344]
        require(differences == expected, f"{version} {name} mismatches: {differences}")
        negatives.append({"control": name, "mismatch_offsets": differences, "sha256": digest(bad)})

    return linked, {
        **metadata,
        "generator_sha256": generators,
        "generated_assembly_sha256": digest(generated.read_bytes()),
        "object_sha256": digest(obj),
        "linked_text_sha256": digest(linked),
        "before_link_raw_equal_bytes": sum(a == b for a, b in zip(original, target)),
        "linked_raw_equal_bytes": sum(a == b for a, b in zip(linked, target)),
        "negative_controls": negatives,
    }


def first_line(command):
    return subprocess.check_output(command, text=True, stderr=subprocess.STDOUT).splitlines()[0]


def compare(args, scratch):
    node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(node) == TARGET, "target identity")
    text_va, text = section(node, ".text")
    target = text[TEXT_VA - text_va:TEXT_VA - text_va + TEXT_LEN]
    require(len(target) == TEXT_LEN, "target section extent")

    baseline = json.loads((PACKET.parent / "RE-002-node115-keccak-native-link/linked-comparison.json").read_text())
    functions = baseline["records"]
    require(len(functions) == 4 and sum(r["end"] - r["start"] for r in functions) == 1197,
            "four registered function extents")

    builds = {}
    binaries = {}
    for version in VERSIONS:
        linked, record = build_sha3(args, version, scratch, target)
        rows = []
        for function in functions:
            lo, hi = function["offset"], function["offset"] + function["end"] - function["start"]
            candidate = linked[lo:hi]
            captured = target[lo:hi]
            require(candidate == captured and digest(candidate) == function["sha256"], function["id"])
            rows.append({**function, "raw_equal_bytes": len(candidate)})
        record["functions"] = rows
        record["function_raw_equal_bytes"] = sum(r["raw_equal_bytes"] for r in rows)
        builds[version] = record
        binaries[version] = linked

    keccak = [archive_metadata(args.keccak_asm_018, "keccak-asm", "0.1.8"),
              archive_metadata(args.keccak_asm_019, "keccak-asm", "0.1.9")]
    same_assembly = builds["0.1.8"]["generated_assembly_sha256"] == builds["0.1.9"]["generated_assembly_sha256"]
    same_linked = binaries["0.1.8"] == binaries["0.1.9"]
    require(same_assembly and same_linked, "version outputs unexpectedly discriminate")
    report = {
        "target_sha256": TARGET,
        "section_va": TEXT_VA,
        "section_length": TEXT_LEN,
        "function_window_count": len(functions),
        "function_bytes_per_build": 1197,
        "host": platform.platform(),
        "tools": {
            "cc": first_line([args.cc, "--version"]),
            "ld": first_line([args.ld, "--version"]),
            "perl": first_line(["perl", "-e", "printf \"%vd\\n\", $^V"]),
            "python": platform.python_version(),
        },
        "keccak_asm_dependencies": keccak,
        "builds": builds,
        "cross_version": {
            "identical_generator_inputs": builds["0.1.8"]["generator_sha256"] == builds["0.1.9"]["generator_sha256"],
            "identical_generated_assembly": same_assembly,
            "identical_linked_text": same_linked,
            "linked_text_sha256": digest(binaries["0.1.8"]),
        },
        "observation": "Both sha3-asm versions reproduce all 1,197 function bytes and the complete 1,613-byte section.",
        "inference": "These native bytes cannot distinguish sha3-asm 0.1.8 from 0.1.9, nor the corresponding keccak-asm dependency version.",
        "scope_limit": "No Rust wrapper, dependency-lock, runtime-dispatch, whole-program or behavioral version claim.",
        "registry_change": "None; the four existing raw-equal windows are not duplicated.",
    }
    outputs = {
        "sha3-asm-0.1.8-linked-text.bin": binaries["0.1.8"],
        "sha3-asm-0.1.9-linked-text.bin": binaries["0.1.9"],
        "comparison.json": (json.dumps(report, indent=2) + "\n").encode(),
    }
    return outputs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sha3-asm-018", type=Path, required=True)
    parser.add_argument("--sha3-asm-019", type=Path, required=True)
    parser.add_argument("--keccak-asm-018", type=Path, required=True)
    parser.add_argument("--keccak-asm-019", type=Path, required=True)
    parser.add_argument("--cc", required=True)
    parser.add_argument("--ld", required=True)
    parser.add_argument("--output-dir", type=Path, help="Write outputs instead of checking retained evidence")
    args = parser.parse_args()
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="keccak-version-", dir=ROOT / "work") as work:
        outputs = compare(args, Path(work))
    for name, data in outputs.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require(data == (PACKET / name).read_bytes(), name + " changed")
        print(f"{digest(data)}  {name}")


if __name__ == "__main__":
    main()

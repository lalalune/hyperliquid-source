#!/usr/bin/env python3
"""Extract and compare the three retained static probes for 0x2c8e830.

No probe or target is executed. Relocation destinations come from independent
#115 call/GOT observations. A complete linked-body comparison is still required;
relocation-qualified or patched bodies receive no reconstruction credit.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path
import struct

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
VA = 0x2C8E830
END = 0x2C8E8F7
NODE_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SHA256 = "af6480449f47baff6e30d68e57bce713a8f4b47e807c0cfff3f783acfad07a60"
ROLES = ("pop", "payload", "free", "resume", "panic")
DESTINATIONS = {
    "pop": 0x2CCEEA0,
    "payload": 0x2C99F50,
    "free": 0x64DF4A0,
    "resume": 0x63F0A50,
    "panic": 0x64DF4C0,
}
TARGET_FIELDS = ((58, 4, "pop"), (73, 4, "payload"), (89, 9, "free"),
                 (189, 4, "resume"), (195, 9, "panic"))
EXPECTED = {
    "eight": {
        "raw": "cb115b86a9efc0c885bfd43e102acade1db4aee13ec7b0d9d527351cb51ceafe",
        "linked": "e28fbd3e1471f5ece7856736455fd0cbee77005c3f385dc6895da3a95b2fd843",
        "differences": [40, 67],
    },
    "nine": {
        "raw": "148fc1918f83b47b9cb4d4fce34938473dca0c9bb9721120f33137d3c6a5646e",
        "linked": "1204852885b1706fa4c8e63e3b0d0887fc6d4f99edd28a255d745dc177216e4d",
        "differences": [67],
    },
    "boundary": {
        "raw": "a176b72b038d7caf497e6128484a86e80ed5ca252edb88e3808e98c91b93c4cf",
        "linked": "c93d823853193de6f6cb558845725d66c34a4c9650fc5ee20876fbec36af8ac3",
        "differences": [19, 20, 21, 22, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36,
                        37, 38, 39, 40, 43, 44, 45, 46, 47, 67, 68, 69, 70, 71, 72,
                        73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87,
                        88, 89, 90, 91, 92, 93, 94, 95],
    },
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def target_body():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(sha(data) == NODE_SHA256, "wrong node #115 input")
    elf = ELFFile(io.BytesIO(data))
    offset, = elf.address_offsets(VA, END - VA)
    body = data[offset:offset + END - VA]
    require(sha(body) == TARGET_SHA256, "wrong target FDE body")
    for offset, kind, role in TARGET_FIELDS:
        displacement, = struct.unpack_from("<i", body, offset)
        destination = VA + offset + 4 + displacement
        require(destination == DESTINATIONS[role], f"target {role} endpoint")
        require(kind == (9 if role in ("free", "panic") else 4), "target field kind")
    return body


def role(name):
    if name == "_rjem_sdallocx":
        return "free"
    if name == "_Unwind_Resume":
        return "resume"
    if "panic_in_cleanup" in name:
        return "panic"
    if "3pop17" in name:
        return "pop"
    if "Drop$GT$4drop" in name and "queueprobe..Frame" in name:
        return "payload"
    raise ValueError("unexpected relocation symbol: " + name)


def extract(directory):
    options = []
    for path in sorted(directory.glob("queueprobe.queueprobe.*.rcgu.o")):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for index, section in enumerate(obj.iter_sections()):
            if not section.name.startswith(".text.") or "ArcInner" not in section.name:
                continue
            if "mpsc..chan" not in section.name or "Buffer$LT$44_usize$GT$" not in section.name:
                continue
            raw = section.data()
            if len(raw) != END - VA:
                continue
            rela, = [r for r in obj.iter_sections()
                     if r["sh_type"] == "SHT_RELA" and r["sh_info"] == index]
            symbols = obj.get_section(rela["sh_link"])
            fields = []
            for entry in rela.iter_relocations():
                offset = entry["r_offset"]
                kind = entry["r_info_type"]
                addend = entry["r_addend"]
                symbol = symbols.get_symbol(entry["r_info_sym"])
                name = symbol.name or obj.get_section(symbol["st_shndx"]).name
                assigned = role(name)
                require(kind == (9 if assigned in ("free", "panic") else 4),
                        f"{assigned} relocation kind")
                require(addend == -4 and raw[offset:offset + 4] == bytes(4),
                        f"{assigned} relocation operand")
                fields.append(dict(offset=offset, type=kind, addend=addend, role=assigned,
                                   symbol=name, destination=DESTINATIONS[assigned]))
            require(sorted(f["role"] for f in fields) == sorted(ROLES), "relocation roles")
            fields.sort(key=lambda f: ROLES.index(f["role"]))
            options.append((path.name, section.name, raw, fields))
    require(len(options) == 1, f"expected one 199-byte candidate in {directory}")
    return options[0]


def link(raw, fields):
    image = bytearray(raw)
    for field in fields:
        offset = field["offset"]
        require(image[offset:offset + 4] == bytes(4), "relocation already linked")
        displacement = field["destination"] + field["addend"] - VA - offset
        struct.pack_into("<i", image, offset, displacement)
    return bytes(image)


def disassembly(label, body):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    lines = [label]
    total = 0
    for insn in decoder.disasm(body, VA):
        lines.append(f"+{insn.address - VA:04x} {insn.bytes.hex():24} {insn.mnemonic:8} {insn.op_str}".rstrip())
        total += insn.size
    require(total == len(body), f"incomplete {label} disassembly")
    return "\n".join(lines) + "\n"


def generate(directories):
    target = target_body()
    variants = []
    disassemblies = [disassembly("target", target)]
    images = {}
    for name in ("eight", "nine", "boundary"):
        unit, symbol, raw, fields = extract(directories[name])
        linked = link(raw, fields)
        differences = [i for i, (a, b) in enumerate(zip(linked, target)) if a != b]
        expected = EXPECTED[name]
        require(sha(raw) == expected["raw"], f"{name} raw digest")
        require(sha(linked) == expected["linked"], f"{name} linked digest")
        require(differences == expected["differences"], f"{name} difference set")
        relocation_bytes = {i for f in fields for i in range(f["offset"], f["offset"] + 4)}
        relocation_differences = sorted(relocation_bytes.intersection(differences))
        require(name == "boundary" or not relocation_differences,
                f"{name} unexpected difference inside relocation")
        variants.append(dict(name=name, unit=unit, symbol=symbol, raw_sha256=sha(raw),
                             linked_sha256=sha(linked), fields=fields,
                             differences=differences, difference_count=len(differences),
                             differences_in_relocation_bytes=relocation_differences,
                             exact=False))
        images[name] = (raw, linked)
        disassemblies.extend([disassembly(name + " linked", linked), ""])
    # Harness controls only. These artificial patches are never emitted as candidates.
    eight = bytearray(images["eight"][1])
    for offset in EXPECTED["eight"]["differences"]:
        eight[offset] = target[offset]
    require(bytes(eight) == target, "two-byte comparator control")
    wrong_endpoints = []
    for field in variants[0]["fields"]:
        changed = bytearray(eight)
        displacement, = struct.unpack_from("<i", changed, field["offset"])
        struct.pack_into("<i", changed, field["offset"], displacement + 8)
        require(changed != target, "wrong endpoint accepted")
        wrong_endpoints.append(dict(role=field["role"], offset=field["offset"],
                                    sha256=sha(changed),
                                    differences=sum(a != b for a, b in zip(changed, target))))
    require(eight[:-1] != target and eight + b"\xcc" != target, "length control")
    mutations = 0
    for i in range(len(target)):
        changed = bytearray(eight)
        changed[i] ^= 1
        require(changed != target, "mutation accepted")
        mutations += 1
    report = dict(
        target_sha256=NODE_SHA256, start=VA, end=END, length=END - VA,
        target_body_sha256=TARGET_SHA256, exact_candidates=0, registered=False,
        variants=variants,
        comparator_controls=dict(
            note="Artificial in-memory patches only; not emitted source or reconstruction evidence.",
            two_byte_patch_reproduces_target=True, wrong_endpoints=wrong_endpoints,
            rejected_single_byte_mutations=mutations, rejected_length_controls=2))
    outputs = {"target.bin": target, "comparison.json": (json.dumps(report, indent=2) + "\n").encode(),
               "comparison-disassembly.txt": ("\n".join(disassemblies).rstrip() + "\n").encode()}
    for name, (raw, linked) in images.items():
        outputs[name + "-raw.bin"] = raw
        outputs[name + "-linked.bin"] = linked
    return outputs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    for name in EXPECTED:
        parser.add_argument("--" + name, type=Path, help=f"object output directory for {name} probe")
    args = parser.parse_args()
    if args.write:
        directories = {name: getattr(args, name) for name in EXPECTED}
        require(all(directories.values()), "--write requires --eight, --nine and --boundary")
        outputs = generate(directories)
        for name, data in outputs.items():
            (HERE / name).write_bytes(data)
    else:
        require(not any(getattr(args, name) for name in EXPECTED), "object directories require --write")
        # Re-link retained raw bodies and recheck every byte and relocation record.
        report = json.loads((HERE / "comparison.json").read_text(encoding="utf-8"))
        target = target_body()
        require((HERE / "target.bin").read_bytes() == target, "target.bin drift")
        images = {}
        disassemblies = [disassembly("target", target)]
        for variant in report["variants"]:
            name = variant["name"]
            raw = (HERE / (name + "-raw.bin")).read_bytes()
            linked = link(raw, variant["fields"])
            require(raw == (HERE / (name + "-raw.bin")).read_bytes(), name + " raw readback")
            require(linked == (HERE / (name + "-linked.bin")).read_bytes(), name + " linked drift")
            require(sha(raw) == EXPECTED[name]["raw"], name + " raw digest")
            require(sha(linked) == EXPECTED[name]["linked"], name + " linked digest")
            differences = [i for i, (a, b) in enumerate(zip(linked, target)) if a != b]
            require(differences == EXPECTED[name]["differences"] == variant["differences"],
                    name + " differences")
            require(linked != target, name + " unexpected exact candidate")
            images[name] = linked
            disassemblies.extend([disassembly(name + " linked", linked), ""])
        expected_disassembly = ("\n".join(disassemblies).rstrip() + "\n").encode()
        require((HERE / "comparison-disassembly.txt").read_bytes() == expected_disassembly,
                "candidate disassembly drift")
        # Recompute, rather than merely reread, every comparator corruption control.
        eight = bytearray(images["eight"])
        for offset in EXPECTED["eight"]["differences"]:
            eight[offset] = target[offset]
        require(bytes(eight) == target, "two-byte comparator control")
        wrong_endpoints = []
        for field in report["variants"][0]["fields"]:
            changed = bytearray(eight)
            displacement, = struct.unpack_from("<i", changed, field["offset"])
            struct.pack_into("<i", changed, field["offset"], displacement + 8)
            require(changed != target, "wrong endpoint accepted")
            wrong_endpoints.append(dict(role=field["role"], offset=field["offset"],
                                        sha256=sha(changed),
                                        differences=sum(a != b for a, b in zip(changed, target))))
        require(eight[:-1] != target and eight + b"\xcc" != target, "length control")
        mutations = 0
        for i in range(len(target)):
            changed = bytearray(eight)
            changed[i] ^= 1
            require(changed != target, "mutation accepted")
            mutations += 1
        controls = report["comparator_controls"]
        require(controls["wrong_endpoints"] == wrong_endpoints and
                controls["rejected_single_byte_mutations"] == mutations and
                controls["rejected_length_controls"] == 2, "corruption control record drift")
        expected = json.dumps(report, indent=2) + "\n"
        require((HERE / "comparison.json").read_text(encoding="utf-8") == expected, "comparison formatting")
    print("verified target 0x2c8e830..0x2c8e8f7; exact candidates: 0")
    for name, expected in EXPECTED.items():
        print(name, "differences", expected["differences"])


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Check the #115 metadata conversion's static evidence. Never executes target bytes."""
import argparse
from hashlib import sha256
from pathlib import Path
import struct
import sys

import capstone

sys.path.insert(0, str(Path("tools").resolve()))
from elf_index import sections
from fde_extents import eh_frame_records

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ORACLE = "b68fc70d59678870c952b83f56f912f53e94b16ad5ef34b884cf3e439080f537"
HERE = Path(__file__).resolve().parent

# Each row starts at a linked .text FDE. Other numbers are selected
# instructions in that FDE. Direct calls are disassembled with their targets.
SITES = """
17b9270 17b935c 17b937b 17b93bf
1a568d0
1c31270 1c3186d 1c31993 1c32f44
1af49d0
4469de0 446a550 446a555
2bc2700 2bc2717 2bc28bd 2bc28c1 2bc28ca 2bc28d8 2bc28db 2bc28ee 2bc28f2 2bc28f5 2bc28fe 2bc2902 2bc2949 2bc294c 2bc295b 2bc296c 2bc29ab 2bc2a12 2bc2a6b 2bc2a7a 2bc2a8a 2bc2ae0 2bc2af0 2bc2af6 2bc2af8 2bc2b09 2bc2b11 2bc2b1d 2bc2b31 2bc2b36 2bc2b38 2bc2b3f 2bc2b55 2bc2b61 2bc2b67 2bc2b69 2bc2b6d 2bc2b86
2bc0900 2bc0943 2bc099b 2bc09ad 2bc09bc 2bc0a11 2bc0a23 2bc0a8d 2bc0a9c 2bc0aa8 2bc0ac8 2bc0acf 2bc0ad3 2bc0ad6 2bc0ad8 2bc0ba8 2bc0b2f 2bc0b4b 2bc0b65 2bc0b71 2bc0b95
226a340 226a359 226a35c
21f4640 21f465e 21f4672
2750eb0 2750ec0 2750eec 2750efe 2750f16 2750f20 2750f25 2750f2f 2750f4e
224d600 224d61b 224d622 224d626 224d633 224d700 224d70d 224d720 224d728 224d7cb 224d7fb
228a720 228a75b 228a797 228a7ad
22962a0 229638b 2296390 2296395 2296398 22963a4
2296fa0 229706f 2297078
21f5d30 21f5d5b 21f5d95
2bc37a0 2bc3829 2bc38dc 2bc39bf 2bc3a35 2bc3a3a 2bc3b07
22671c0 2267267 226733b 22673d5
2291710 2291788 229184e 2291852 2291868 22918ab
2bc5690 2bc56ad 2bc56b1 2bc56b6 2bc56ca 2bc5703 2bc5706 2bc5738 2bc576c 2bc576f 2bc57a1
2268260 22682f7 22683cb 2268465
2289350 22893c7 22893dd
21f5ec0 21f5ede 21f5ef2
224b130 224b14b 224b163 224b230 224b23d 224b250 224b2fb 224b32b
228e480 228e4bc 228e4f8 228e5b8
2296160 229622f 2296238
2bc4cf0 2bc4d07 2bc4d0f 2bc4d13 2bc4d17 2bc4d5e 2bc4d80 2bc4d9e 2bc4dcc 2bc4dea 2bc4e02 2bc4e05 2bc4e11 2bc4e40 2bc4e61 2bc4e76 2bc4e7d 2bc4e85 2bc4e90 2bc4e94 2bc4e98 2bc4e9a 2bc4ea4 2bc4eaf 2bc4ed0
29249e0 29249e7 29249ea 29249ec 29249ee 29249f1 2924a07 2924a1f 2924a47 2924a5f 2924a67 2924a84 2924a9c 2924aa4
226a3b0 226a3c4
226cf70 226cf7a 226cf7e 226cfb1
227e5c0 227e5ff 227e619 227e631 227e636 227e63d 227e649 227e668
"""
LITERALS = {
    0x60C383: b"hip3_backstop_liquidator_state",
    0x60C3A1: b"ss", 0x60C3A3: b"df", 0x60D3B0: b"lct", 0x459F78: b"Time",
    0x60D304: b"disabled_state", 0x60C45F: b"Na", 0x60C461: b"UserDisabled",
    0x60C46D: b"ValidatorDisabled", 0x60C47E: b"m",
}
RELOCATIONS = {
    0x64E4D08: 0x2EABB50, 0x64E1158: 0x1628BC0, 0x642C218: 0x21F3630, 0x64E1160: 0x162A760,
}


def require(ok, label):
    if not ok:
        raise ValueError(label)


def evidence():
    data = Path("artifacts/node/115/hl-node").read_bytes()
    require(sha256(data).hexdigest() == TARGET, "wrong node")
    oracle = Path("research/work-items/RE-007-i3920-dex-metadata-reader/oracle.tsv")
    require(sha256(oracle.read_bytes()).hexdigest() == ORACLE, "wrong reader oracle")
    secs = sections(data)
    _, frames = eh_frame_records(data, secs)
    ends = {f["start"]: f["end"] for f in frames}

    def raw(section, va, length):
        s, = [s for s in secs if s["name"] == section]
        pos = va - s["address"]
        require(0 <= pos and pos + length <= s["size"], f"{va:#x} outside {section}")
        off = s["offset"] + pos
        return data[off:off + length]

    yield "record\tva\tbytes_or_sha256\tobservation"
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for line in SITES.strip().splitlines():
        start, *sites = (int(a, 16) for a in line.split())
        end = ends[start]
        code = raw(".text", start, end - start)
        decoded = {a: (size, f"{op} {args}".strip())
                   for a, size, op, args in cs.disasm_lite(code, start)}
        require(sum(size for size, _ in decoded.values()) == len(code), f"short decode {start:#x}")
        yield f"fde\t{start:#x}\t{sha256(code).hexdigest()}\tend={end:#x}"
        for site in sites:
            size, instruction = decoded[site]
            bs = raw(".text", site, size)
            yield f"insn\t{site:#x}\t{bs.hex()}\t{instruction}"

    base = 0x60923C
    table = raw(".rodata", base, 16)
    targets = [base + x for x in struct.unpack("<4i", table)]
    require(targets == [0x2BC0AD8, 0x2BC0BA8, 0x2BC0B2F, 0x2BC0B4B], "disabled labels")
    yield f"table\t{base:#x}\t{table.hex()}\t{','.join(map(hex, targets))}"
    for va, text in LITERALS.items():
        bs = raw(".rodata", va, len(text))
        require(bs == text, f"literal {va:#x}")
        yield f"literal\t{va:#x}\t{bs.hex()}\t{bs.decode()}"

    rela, = [s for s in secs if s["name"] == ".rela.dyn"]
    seen = set()
    for slot, info, to in struct.iter_unpack("<QQq", raw(".rela.dyn", rela["address"], rela["size"])):
        if slot in RELOCATIONS:
            require(slot not in seen and info == 8 and to == RELOCATIONS[slot] and to in ends,
                    f"relocation {slot:#x}")
            seen.add(slot)
            bs = struct.pack("<QQq", slot, info, to)
            yield f"rela\t{slot:#x}\t{bs.hex()}\tR_X86_64_RELATIVE {to:#x}"
    require(seen == RELOCATIONS.keys(), "missing relocation")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--emit", action="store_true", help="print the static observations")
    args = parser.parse_args()
    rows = list(evidence())
    result = ("\n".join(rows) + "\n").encode()
    if args.emit:
        sys.stdout.buffer.write(result)
    else:
        require(result == (HERE / "anchors.tsv").read_bytes(), "static evidence changed")
        print(f"node115 {TARGET} reader oracle {ORACLE}")
        for kind in ("fde", "insn", "table", "literal", "rela"):
            print(kind, sum(row.startswith(kind + "\t") for row in rows))
        print("anchors.tsv", sha256(result).hexdigest(), "OK")

"""Print selected static #115 instructions, table entries and relocation records from the repo root."""
from csv import DictReader
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from struct import iter_unpack, unpack

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile


elf = Path("artifacts/node/115/hl-node").read_bytes()
digest = sha256(elf).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node 115 sha256", digest)
image = ELFFile(BytesIO(elf))
assert image["e_machine"] == "EM_X86_64" and image.little_endian
text = image.get_section_by_name(".text")
rodata = image.get_section_by_name(".rodata")
rela = image.get_section_by_name(".rela.dyn")
frame = image.get_section_by_name(".eh_frame")
for section in (text, rodata, rela, frame):
    print(section.name, "va", hex(section["sh_addr"]), "file", hex(section["sh_offset"]))


def read(section, va, size):
    offset = va - section["sh_addr"]
    assert offset >= 0 and offset + size <= section["sh_size"]
    start = section["sh_offset"] + offset
    return elf[start:start + size]


index = 0xa1 - 0x86
kind = read(rodata, 0x79dd60 + index, 1)
print(f"0x79dd60[{index}] = {kind.hex()}")
assert kind == b"\x03"
for base, arm, target in (
    (0x79b6e0, index, 0x36c5aa7), (0x609f00, index, 0x2bdaa68),
    (0x79afb0, index, 0x36c3115), (0x60a080, index, 0x2bdb5f5), (0x60a360, index, 0x2bdbe65),
    (0x60aeac, 4, 0x2c58ada), (0x60ae6c, 4, 0x2c57c91), (0x5fe5f4, 4, 0x29489dd),
    (0x60aeac, 14, 0x2c589a5), (0x60aeac, 15, 0x2c589a5),
    (0x60ae6c, 14, 0x2c57bb4), (0x60ae6c, 15, 0x2c57bb4),
    (0x5fe5f4, 14, 0x2948982), (0x5fe5f4, 15, 0x2948b9a),
):
    data = read(rodata, base + 4 * arm, 4)
    assert base + unpack("<i", data)[0] == target
    print(f"{base:#x}[{arm}] {data.hex()} -> {target:#x}")
for va, size in (
    (0x60e6d5, 37), (0x60e648, 27), (0x60e46a, 31), (0x458280, 32),
    (0x7bc24b, 36), (0x7bc384, 5), (0x7bc208, 23), (0x7bc033, 20), (0x7bc000, 24),
):
    print(f"{va:#x}", read(rodata, va, size))
for va in (0x458dc8, 0x4592d8, 0x458fe8):
    data = read(rodata, va, 8)
    print(f"{va:#x} {data.hex()} double", unpack("<d", data)[0])

slots = {0x64e4e38, 0x64e4ec8, 0x64e4e90, 0x64e9558, 0x64e7168, 0x64e7cc8, 0x64e7cd0,
         0x64e7cd8, 0x64e6b48, 0x64e7ce0, 0x64e5a60, 0x64e5a50, 0x64e7a78,
         0x64e6ac8, 0x64e64a0, 0x64e7cf0, 0x64e6468, 0x64e5af8, 0x64e6ad0}
for slot, info, addend in iter_unpack("<QQq", rela.data()):
    if slot in slots:
        assert info == 8
        print(f"RELA {slot:#x} R_X86_64_RELATIVE {addend:#x}")
        slots.remove(slot)
assert not slots

# Half-open intervals of instruction starts. Decode from the FDE start in every case.
windows = {
    0x36c2030: "36c2030-36c204e",
    0x36c5a80: "36c5a80-36c5aa8",
    0x2bda7c0: "2bda82a-2bda84c 2bdaa68-2bdaa82",
    0x2c0e9a0: ("2c0e9b9-2c0e9d3 2c0ea0d-2c0ea23 2c0ea58-2c0ea89 2c0ea99-2c0eac4 2c0eb19-2c0eb27 "
                "2c0eb45-2c0eb4d 2c0eb99-2c0eba7 2c0ebc5-2c0ebc9 2c0ebfd-2c0ec44 2c0ec55-2c0ecac"),
    0x36c30f0: "36c30f0-36c3116",
    0x2c12690: ("2c126b2-2c126b7 2c127af-2c127c8 2c12954-2c12969 2c12998-2c129aa "
                "2c129be-2c129fc 2c12a78-2c12a86"),
    0x2bdb5b0: "2bdb5b5-2bdb5d9 2bdb5f5-2bdb613",
    0x2bdbaa0: "2bdbb0c-2bdbb2f 2bdbe65-2bdbe92",
    0x2948700: "2948729-29487fc 2948982-29489b9 29489dd-2948a11 2948b9a-2948bcb 2949105-294910d 294915d-2949177",
    0x2c58950: "2c58963-2c58992 2c589a5-2c58a16 2c58a2b-2c58a37 2c58a49-2c58ab4 2c58ada-2c58adf",
    0x2c57b00: "2c57b17-2c57b47 2c57bcb-2c57c2e 2c57c91-2c57c9a 2c57cca-2c57cdf",
    0x2358cb0: "2358cd9-2358ce9 2358d5d-2358d67 2358da2-2358dac 2358dda-2358de4",
    0x2c56940: "2c56943-2c5696c 2c5698b-2c56995 2c569b5-2c569d0 2c56a14-2c56a2c",
    0x2c53850: ("2c53882-2c538ad 2c538fb-2c53913 2c5393e-2c53956 2c53a01-2c53a11 "
                "2c53b11-2c53b24 2c53b80-2c53b91 2c53bab-2c53bbe 2c53c01-2c53c0d 2c53c2b-2c53c64 "
                "2c53e05-2c53e1b 2c53e34-2c53e48 2c53eac-2c53eba 2c53ec8-2c53edf "
                "2c53f19-2c53f3b 2c54042-2c54054 2c54074-2c5408a"),
    0x2c4e2c0: "2c4e318-2c4e32b 2c4e36f-2c4e385 2c4e3be-2c4e3d0",
    0x3c484f0: ("3c484fe-3c48509 3c4855c-3c48563 3c4866b-3c48689 3c486b0-3c486bd "
                "3c486d0-3c48702 3c48753-3c4875c 3c48779-3c487ae 3c487b3-3c487cc"),
    0x23e6390: "23e64ed-23e64f4 23e6511-23e6518",
    0x2c51f20: "2c51f41-2c51f71",
    0x2c52d30: ("2c52d4c-2c52d72 2c52d7a-2c52d87 2c52dd0-2c52e01 2c52e5a-2c52e5f 2c52ed8-2c52f03 "
                "2c52f3c-2c52f5e 2c52f94-2c52fe9 2c5302b-2c5304c 2c53063-2c53077 2c530e0-2c53101 "
                "2c53113-2c53178 2c53195-2c531a9 2c531d4-2c531e4 2c5323e-2c53255 "
                "2c53343-2c53357 2c533d7-2c53404"),
    0x36c8430: "36c8441-36c8452 36c855e-36c8572 36c869c-36c86a8 36c86d3-36c86e9",
    0x37c18f0: "37c1948-37c19a7",
    0x22c08f0: "22c0965-22c096c 22c09dd-22c09e9 22c0a2e-22c0a4b 22c0bb0-22c0bbc 22c0c07-22c0c24",
    0x3c497c0: "3c49968-3c499c2 3c49d61-3c49d66",
    0x38d2790: "38d279a-38d27ae 38d27eb-38d27f2 38d280b-38d2824",
    0x3c11570: "3c1184d-3c11868",
    0x46aae30: "46aae3d-46aae83 46aaec2-46aaed4",
    0x2c58c70: "2c58e60-2c58e65 2c58ee4-2c58ee9 2c58f88-2c58fb6 2c59030-2c5904c 2c59077-2c59080 2c59192-2c591ab 2c5927d-2c592a3",
    0x2c53550: "2c53565-2c53598 2c53601-2c5360b 2c5365b-2c53684 2c536b2-2c536b7 2c536ca-2c5379d 2c537bc-2c537e1",
    0x235feb0: "235fed0-235fedb 235fef6-235ff0b 235ff1f-235ff26 235ff45-235ff50 235ff62-235ff77 235ff9d-235ffaf",
    0x3ce6d20: "3ce6d6e-3ce6d8f 3ce6e3f-3ce6e4b",
    0x23e8450: "23e8474-23e848b 23e84b6-23e84cb 23e84f0-23e84fe 23e87cf-23e87f3",
    0x23e3680: ("23e36a1-23e36b8 23e36be-23e36cb 23e3805-23e380e 23e39b8-23e39c2 23e39d2-23e39d6 "
                "23e3a1f-23e3a23 23e3a36-23e3a48 23e3a6a-23e3a8a 23e3ab3-23e3ae8"),
    0x2dcc500: "2dcc60b-2dcc619 2dcc649-2dcc64e 2dcc67d-2dcc681 2dcc86f-2dcc87b",
    0x23d0600: "23d14c5-23d14ca 23d1b83-23d1b8a 23d1e84-23d1e89 23d23c1-23d23c6 23d23fe-23d2403 23d2482-23d2496",
    0x2d324a0: ("2d324b1-2d324c4 2d325cc-2d325d1 2d3265b-2d32660 2d326f6-2d32707 "
                "2d32895-2d328b7 2d329a5-2d329aa 2d32a5a-2d32a63"),
    0x241a3c0: "241a423-241a42c",
}
with open("work/index/node-115-fde.tsv") as f:
    rows = {int(row["start_va"], 16): row for row in DictReader(f, delimiter="\t") if int(row["start_va"], 16) in windows}
dis = Cs(CS_ARCH_X86, CS_MODE_64)
for start, spans in windows.items():
    row = rows[start]
    end = int(row["end_va"], 16)
    fde = int(row["fde_va"], 16)
    _, distance, delta, size = unpack("<IIiI", read(frame, fde, 16))
    assert fde + 4 - distance == int(row["cie_va"], 16)
    assert fde + 8 + delta == start and size == end - start
    data = read(text, start, size)
    assert row["section"] == ".text" and len(data) == int(row["size"])
    print(f"\nFDE {row['fde_va']} [{start:#x},{end:#x}) {len(data)} bytes sha256 {sha256(data).hexdigest()}")
    instructions = list(dis.disasm_lite(data, start))
    assert sum(size for _, size, _, _ in instructions) == len(data)
    for span in spans.split():
        lo, hi = [int(v, 16) for v in span.split("-")]
        assert start <= lo < hi <= end
        for va, size, op, args in instructions:
            if lo <= va < hi:
                raw = data[va-start:va-start+size].hex()
                print(f"{va:08x} {raw:24s} {op} {args}".rstrip())

"""RE-012 #3911. Static x86-64 evidence only. Run from repository root."""
import csv
import hashlib
import json
from pathlib import Path
import platform
import re
import subprocess

if not __debug__:
    raise SystemExit("refusing optimized Python (-O/-OO)")

NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CENSUS = Path("research/work-items/RE-002-node115-collections-monomorph-census")
CMP, COPY, QUICK = 0x64dfb50, 0x64df508, 0x64eb198
# Observed destinations in increasing field order, including cold edges.
EDGES = {
    0x476cbd0: [0x64df498, 0x64df480, 0x47865b0, 0x64df4a0, 0x64df498,
                0x476c5c0, 0x63f0a50],
    0x47865b0: [QUICK, CMP, CMP, CMP, COPY, QUICK, QUICK, COPY, CMP, CMP, QUICK],
    0x476e8a0: [0x4769970, CMP, CMP, 0x4767760, CMP, CMP, COPY, QUICK, CMP,
                CMP, COPY, CMP, 0x47865b0, 0x7e1425, 0x6496500, 0x64df6b8,
                0x6496518, 0x64df570],
    0x4767760: [0x4767760] * 3 + [CMP, CMP],
    0x4769970: [0x4768230] * 2 + [CMP] * 5 + [0x64dfb58, COPY, 0x63f0a50],
    0x4768230: [CMP] * 3,
}

# Decode from FDE starts. Keep representative decision and movement sites.
KEEP = {
    0x476be20: "476be55 476be5a 476be5f 476be72 476bf18 476bf1c 476bf32 476bf37 476bf3d 476be7d",
    0x476cbd0: "476cc14 476cc44 476cc80 476cc84 476cc8e",
    0x47865b0: """478660d 4786613 478661f 4786701 4786708 4786712 4786741 478679a 478679e 47867a2 47867ab
        47867b2 47867b5 47867bc 47867c2 47867c6 47867d2 478682c 47868ac 47868da
        47868e6 4786928 478694c 4786950 4786a36 4786a39 4786a51 4786a5e 4786a80 4786a83 4786acf 4786b48 4786bb4
        4786bc0 4786bd4 4786bde 4786bf0 4786c03 4786c0b 4786c1d 4786c5b
        4786c83 4786c8b 4786c9d 4786cb3 4786cb7 4786cc5 4786cda 4786d5b""",
    0x476e8a0: """476e8c1 476e8e4 476e912 476e973 476ea11 476ea35 476ea86 476ea9c
        476eaf2 476eafa 476eb03 476eb07 476eb0b 476eb10 476eb18 476eb1b 476eb1f 476eb2e
        476eb32 476eb3c 476eb54 476eb62 476eb69 476eba5 476ebab 476ebaf 476ebb3 476ebd3
        476ec43 476ebe4 476ec60 476ec6b 476ec88 476ec8c 476ec9f 476ecd5 476ed14 476ed28
        476ed93 476ed9b 476edaf 476edce 476edd2 476edec 476edfd 476ee3f 476ee43 476ee4a 476ee52
        476ee73 476eee3 476ef00 476ef0b 476ef2c 476ef3f 476ef8a 476efa2 476efb0""",
    0x4767760: "47677b2 47677cb 47677ea 476781e 476782a 4767865 4767894 476789a",
    0x4769970: """476999b 47699b0 47699c4 47699cf 4769ac8 4769ad2 4769aeb 4769afc 4769b86 4769c5a 4769ce9
        4769d44 4769d4e 4769d67 4769d7a 4769d80 4769d8f 4769dbc 4769dc9 4769ddb
        4769df0 4769dfa 4769e09 4769e32 4769e50 4769e63 4769e7a""",
    0x4768230: """4768244 476824c 476825e 4768265 4768290 476829e 47682b2 47682db
        47682ff 4768330 4768349 4768355 4768359 476835d 4768364 476836b 4768389
        4768399 476839d 47683b8 47683ce 47683e9 476840c""",
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def output(*args):
    return subprocess.check_output(args, text=True)


def trace():
    print("RE-012 #3911 Linux x86-64 #115", SHA, "Python", platform.python_version())
    for tool in ("objdump", "readelf"):
        print(output(tool, "--version").splitlines()[0])
    with NODE.open("rb") as f:
        assert hashlib.file_digest(f, "sha256").hexdigest() == SHA
    section = next(line for line in output("objdump", "-h", NODE).splitlines()
                   if line.split()[1:2] == [".text"])
    print(section)
    size, base, _, offset = (int(s, 16) for s in section.split()[2:6])
    relocs = output("readelf", "-Wr", NODE)
    for slot, pattern in [(CMP, "GLOB_DAT.*memcmp@"), (COPY, "GLOB_DAT.*memcpy@"),
                          (0x64eb170, "RELATIVE +476cbd0$"), (QUICK, "RELATIVE +476e8a0$")]:
        line, = re.findall(fr"^0+{slot:x} .*R_X86_64_{pattern}.*$", relocs, re.M)
        print(line)

    raw = (CENSUS / "census.json").read_bytes()
    assert digest(raw) == "5b2ec6bb0c153c0be89767b206958a0a217da71a18e18792f6ef63873936ac4b"
    census = json.loads(raw)
    templates = (CENSUS / "bodies.bin").read_bytes()
    assert census["target_sha256"] == SHA and digest(templates) == census["bodies_bin_sha256"]
    print("census", digest(raw), "templates", digest(templates))
    with open("work/index/node-115-fde.tsv") as f:
        ends = {int(row["start_va"], 16): int(row["end_va"], 16)
                for row in csv.DictReader(f, delimiter="\t")}

    for start, selected in KEEP.items():
        end = ends[start]
        assert base <= start < end <= base + size
        asm = output("objdump", "-dw", "-Mintel", f"--start-address={start:#x}",
                     f"--stop-address={end:#x}", NODE)
        sites = set(selected.split())
        for line in asm.splitlines():
            addr = line.strip().split(":")[0]
            if addr in sites:
                sites.remove(addr)
                print(" ".join(line.split(" <")[0].split()))
        assert not sites, sites
        if start in EDGES:
            row, = [r for r in census["windows"] if r["start"] == start]
            with NODE.open("rb") as f:
                f.seek(offset + start - base)
                target = f.read(end - start)
            assert row["end"] == end and digest(target) == row["target_body_sha256"]
            i = row["source_body_offset"]
            body = bytearray(templates[i:i + row["source_body_len"]])
            assert digest(body) == row["source_body_sha256"]
            before = sum(a == b for a, b in zip(body, target, strict=True))
            assert before == row["raw_equal_bytes"]
            for field, dest in zip(row["relocations"], EDGES[start], strict=True):
                pos = field["offset"]
                assert field["width"] == 4 and field["type"] in (2, 4, 9)
                assert field["addend"] == -4 and body[pos:pos+4] == bytes(4)
                body[pos:pos+4] = (dest - start - pos - 4).to_bytes(4, "little", signed=True)
            assert body == target
            print(f"{start:#x}..{end:#x}", row["source_symbol"], digest(target),
                  f"raw {before}/{len(body)} bound {len(body)}/{len(body)}")
            for va in (0x47868ac, 0x4786c0b, 0x476eb3c, 0x476edce, 0x4769dfa, 0x4768399):
                if start <= va < end:
                    pos = va - start
                    index = pos if va == 0x47868ac else pos + 2
                    assert body[index] in (0x79, 0x48, 0x49)
                    corrupt = body.copy()
                    corrupt[index] ^= 1
                    assert corrupt != target
                    print(f"rejected sign flip {va:#x} {body[index]:02x}->{corrupt[index]:02x}")


if __name__ == "__main__":
    trace()

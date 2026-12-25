"""RE-002 #3929. Run from the checkout root. Only the source probe executes."""
from pathlib import Path
import hashlib
import json
import re
import struct
import subprocess
import tempfile
from collections import Counter

from elftools.elf.elffile import ELFFile

V = Path("src/node115-db/vendor")
OP = V / "revm-bytecode-41.0.0/src/opcode.rs"
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def generate(rows):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        # Direct rustc invocations avoid Cargo resolution and build scripts.
        libs = {}
        def build(name, version, edition, *deps):
            src = V / f"{name}-{version}/src/lib.rs"
            print(name, version, digest(src.read_bytes()))
            lib = Path(tmp) / f"lib{name}.rlib"
            args = ["rustc", "--edition", edition, "-L", tmp, "--crate-type=rlib",
                    "--crate-name", name, str(src), "-o", str(lib)]
            for dep in deps:
                args.extend(["--extern", libs[dep]])
            subprocess.run(args, check=True)
            libs[name] = f"{name}={lib}"

        build("fastrand", "2.5.0", "2018")
        build("siphasher", "1.0.4", "2018")
        build("phf_shared", "0.13.1", "2021", "siphasher")
        build("phf_generator", "0.13.1", "2021", "fastrand", "phf_shared")
        build("phf", "0.13.1", "2021", "phf_shared")
        exe = Path(tmp) / "probe"
        args = ["rustc", "--edition", "2021", "-L", tmp,
                str(Path(__file__).with_name("probe.rs")), "-o", str(exe)]
        for dep in ("phf_generator", "phf_shared", "phf"):
            args.extend(["--extern", libs[dep]])
        subprocess.run(args, check=True)
        data = "".join(f"{op} {name}\n" for op, name in rows.items())
        result = subprocess.check_output([str(exe)], input=data, text=True)
    header, pairs, order = result.splitlines()
    key, changed = header.split()
    disps = struct.pack("<62I", *map(int, pairs.split()))
    perm = bytes(map(int, order.split()))
    assert sorted(perm) == list(rows)
    print("key", key, "bucket0 d2+1 changed", changed, "of", len(rows))
    print("disps", disps.hex())
    print("slot->opcode", perm.hex())
    return bytes.fromhex(key)[::-1], disps, perm


assert __debug__
b = NODE.read_bytes()
assert digest(b) == SHA
print("node115", SHA)
src = OP.read_text()
print("opcode.rs", digest(OP.read_bytes()))
rows = {int(o, 16): n for o, n in re.findall(r"^    (0x\w+) => (\w+)\s*=>", src, re.M)}
assert len(rows) == len(set(rows.values())) == 154
key, disps, perm = generate(rows)
print("ELF hits key/disps/PUSH32", b.count(key), b.count(disps), b.count(b"PUSH32"))
assert key not in b and disps not in b and b"PUSH32" not in b
with NODE.open("rb") as stream:
    elf = ELFFile(stream)
    assert elf["e_machine"] == "EM_X86_64" and elf.little_endian
    code = elf.get_section_by_name(".text")
    delta = code["sh_addr"] - code["sh_offset"]
    rela = elf.get_section_by_name(".rela.dyn")
    rel = {a: z for a, info, z in struct.iter_unpack("<QQq", rela.data()) if info == 8}
    copy = next(r for r in rela.iter_relocations() if r["r_offset"] == 0x64df508)
    assert copy["r_info_type"] == 6
    assert elf.get_section(rela["sh_link"]).get_symbol(copy["r_info_sym"]).name == "memcpy"
    frame = elf.get_section_by_name(".eh_frame")
    raw = frame.data()
    base = frame["sh_addr"]
    data = elf.get_section_by_name(".data.rel.ro")
    ro = elf.get_section_by_name(".rodata")
    assert base == 0xca6ed8 and raw[8:17].hex() == "017a5200017810011b"

# This image uses signed PC-relative 32-bit starts for the selected FDEs.
fde = {}
p = 0
while p + 8 <= len(raw):
    length, cie = struct.unpack_from("<II", raw, p)
    if not length:
        break
    if cie and base + p + 4 - cie == 0xca6ed8:
        offset, size = struct.unpack_from("<iI", raw, p + 8)
        fde[base + p + 8 + offset] = (base + p, size)
    p += length + 4


def read(a, size):
    assert code["sh_addr"] <= a and a + size <= code["sh_addr"] + code["sh_size"]
    return b[a-delta:a-delta+size]


def rip(a, n):
    return a + n + struct.unpack("<i", read(a + n - 4, 4))[0]


site = 0x29a1535
assert read(site, 3).hex() == "488d35"
assert read(site+7, 15).hex() == "488dbc24100b0000ba00080000ff15"
assert rip(site+20, 6) == 0x64df508
table = rip(site, 7)
assert table == 0x6441f00
loop = read(0x29a3390, 49)
assert loop.hex() == ("488b85180100000fb60848ffc048898518010000488b04cb"
                      "0fb78c4b0008000048298d88010000720e4889ef4c89feffd0")
print("copy", hex(site), hex(table), "2048 memcpy@0x64df508")
print("dispatch 0x29a3390", loop.hex())
special = (0xe6, 0xe7, 0xe8)
assert [rows[x] for x in special] == ["DUPN", "SWAPN", "EXCHANGE"]
print("PHF slots", [(rows[x], perm.index(x)) for x in special])


def section_bytes(section, va, n):
    off = va - section["sh_addr"]
    assert 0 <= off <= section["sh_size"] - n
    start = section["sh_offset"] + off
    return b[start:start+n]


def exchange(a, body):
    assert body[73:78].hex() == "4839d07662" and 78 + body[77] == 176
    assert body[177:180].hex() == "488d3d" and body[184:186].hex() == "ff15"
    loc, slot = rip(a+177, 7), rip(a+184, 6)
    length, line, col = struct.unpack("<QII", section_bytes(data, loc+8, 16))
    path = section_bytes(ro, rel[loc], length)
    assert path.endswith(b"/revm-interpreter/src/instructions/stack.rs")
    assert (rel[loc], length, line, col) == (0x43094e, 80, 100, 51)
    assert (slot, rel[slot]) == (0x64df848, 0x1681e40)
    print("location", hex(loc), "-> stack.rs:100:51", "call", hex(slot), "->", hex(rel[slot]))


# Independently compare the existing placed helper against the ELF.
windows = json.loads(Path("research/byte-windows/dep-rust-core-01.json").read_text())
helper, size = 0x1681e40, 25
assert fde[helper] == (0xcc3320, size)
window, = [w for w in windows["windows"] if w["start"] == helper]
source = window["source"]
assert window["end"] == helper + size and source["length"] == size
assert source["path"] == "research/work-items/RE-002-node115-p256-keccak-sha2-link/linked-code.bin"
offset = source["offset"]
placed = Path(source["path"]).read_bytes()[offset:offset+size]
actual = read(helper, size)
assert digest(placed) == source["body_sha256"]
assert digest(actual) == window["target_body_sha256"]
assert placed == actual
assert rip(helper+7, 7) == 0x46eb80
assert section_bytes(ro, 0x46eb80, 33) == b"attempt to subtract with overflow"
assert rel[rip(helper+19, 6)] == 0x1680e80
print("helper 0x1681e40 source/target", digest(placed), digest(actual), "25/25", actual.hex())

reference = {}
for t in (0x6441210, table, 0x6485ef8, 0x6486c60, 0x649eea0):
    targets = [rel[t + 8*i] for i in range(256)]
    fallback, count = Counter(targets).most_common(1)[0]
    assert count == 102 and read(fallback, 3).hex() == "b026c3"
    assert read(targets[254], 3).hex() == "b029c3"
    assert [i for i, a in enumerate(targets) if a != fallback] == list(rows)
    assert len(set(targets)) == 155
    wrong = sum(targets[i] != targets[op] for i, op in enumerate(perm))
    assert wrong == 152
    print(hex(t), "fallback", hex(fallback), "domain=154 holes=102 slot mismatches", wrong)
    for op, size in zip(special, (114, 120, 190)):
        a = targets[op]
        record, span = fde[a]
        assert span == size
        body = read(a, span)
        assert body.startswith(bytes.fromhex("80bfa90100000e"))
        assert bytes.fromhex("488b8f180100000fb611b03780fa" +
                             ("52" if op == 0xe8 else "5b")) in body[:32]
        if op not in reference:
            reference[op] = body
        diffs = [i for i, (x, y) in enumerate(zip(body, reference[op])) if x != y]
        print(rows[op], span, digest(body), "diff", diffs)
        if op == 0xe8:
            exchange(a, body)
            assert diffs == ([] if a == 0x2997120 else [180,181,182,183,186,187,188,189])
        else:
            assert not diffs
        print(hex(t+op*8), "->", hex(a), "fde", hex(record),
              "PHF-slot target", hex(targets[perm.index(op)]))
    swapped = targets.copy()
    swapped[0xe6], swapped[0xe7] = swapped[0xe7], swapped[0xe6]
    assert [i for i, a in enumerate(swapped) if a != fallback] == list(rows)
    assert [i for i in special[:2] if read(swapped[i], fde[swapped[i]][1]) != reference[i]] == [0xe6, 0xe7]
print("DUPN/SWAPN swap: domain passed, 2 body mismatches per table")

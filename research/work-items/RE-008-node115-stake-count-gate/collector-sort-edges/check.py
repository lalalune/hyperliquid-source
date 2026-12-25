"""RE-008 #3926. Compare the gate's emitted sort edges and short helper."""
import hashlib
import subprocess
import sys
from pathlib import Path
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("requires assertions")
print(sys.version, elftools.__version__)
binary = Path("artifacts/node/115/hl-node")
digest = hashlib.sha256(binary.read_bytes()).hexdigest()
print("RE-008 #115", digest)
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
with binary.open("rb") as f:
    text = ELFFile(f).get_section_by_name(".text")
    base, code = text["sh_addr"], text.data()


def body(start, end):
    return code[start-base:end-base]


frames = subprocess.check_output(["readelf", "-wf", binary]).splitlines()
for a, b in [(0x28aa050, 0x28aa36e), (0x22bdfa0, 0x22be439),
             (0x26c8910, 0x26c89fe), (0x4f3cef0, 0x4f3d036)]:
    line, = [x for x in frames if f"pc={a:016x}..{b:016x}".encode() in x]
    print(line.decode(), hashlib.sha256(body(a, b)).hexdigest())

rels = subprocess.check_output(["readelf", "-rW", binary]).decode().splitlines()
for slot, kind, name in [(0x64dfb50, "GLOB_DAT", "memcmp@GLIBC_2.2.5"),
                         (0x64e4df8, "RELATIVE", "4f3cef0")]:
    line, = [x for x in rels if x.startswith(f"{slot:016x} ")]
    print(line)
    assert "R_X86_64_" + kind in line and name in line.split()


def resolve(pc, size):
    data = body(pc, pc+size)
    print(hex(pc), data.hex())
    assert data[:-4] == {5: b'\xe8', 6: b'\xff\x15'}[size]
    return pc + size + int.from_bytes(data[-4:], "little", signed=True)


assert resolve(0x28aa136, 5) == resolve(0x28aa2a3, 5) == 0x22bdfa0
assert resolve(0x22be3ce, 5) == 0x26c8910
assert resolve(0x22be3f5, 6) == 0x64e4df8
dispatch = body(0x22be3b8, 0x22be3ce)
print("target dispatch", dispatch.hex())
assert dispatch.hex() == "4983fe15732c488d4c2407ba010000004c89ff4c89f6"


def read_build(folder):
    out = {}
    for path in sorted(folder.glob("probe.probe.*.rcgu.o")):
        with path.open("rb") as f:
            elf = ELFFile(f)
            for sec in elf.iter_sections():
                if not sec.name.startswith(".text."):
                    continue
                name = sec.name[6:]
                if not any(x in name for x in ("4gate8evaluate", "insertion_sort_shift_left",
                                                "driftsort_main", "BTreeSet")):
                    continue
                rs = elf.get_section_by_name(".rela" + sec.name)
                if not rs:
                    continue
                symbols = elf.get_section(rs["sh_link"])
                out[name] = sec.data(), [(r["r_offset"], r["r_info_type"], r["r_addend"],
                                          symbols.get_symbol(r["r_info_sym"]).name)
                                         for r in rs.iter_relocations()]
    return out


root = Path("work/collector-sort")
obj = read_build(root / "a")
assert obj == read_build(root / "b")
gate, = [k for k in obj if "4gate8evaluate" in k]
collect, = [k for k in obj if "BTreeSet" in k and "from_iter" in k]
short, = [k for k in obj if "insertion_sort_shift_left" in k]
long, = [k for k in obj if "driftsort_main" in k]
for caller, callee, count in [(gate, collect, 2), (collect, short, 1), (collect, long, 1)]:
    data, edges = obj[caller]
    hits = [edge for edge in edges if edge[3] == callee]
    print(caller, len(data), hits)
    assert len(hits) == count
    for off, typ, add, _ in hits:
        assert (typ, add, data[off-1]) == (4, -4, 0xe8)
c = obj[collect][0]
print("source dispatch", c[0x129:0x147].hex(), c[0x16c:0x17c].hex())
assert c[0x129:0x143].hex() == "4881fba4010000733a488d4c240fba010000004c89f74c89fee8"
print("long helper source extent", len(obj[long][0]))
raw, edges = obj[short]
print(short, edges, raw.hex())
assert edges == [(62, 9, -4, "memcmp")]
va = 0x26c8910
target = body(va, 0x26c89fe)
print("target", target.hex())


def place(data, slot):
    return data[:62] + (slot - 4 - (va + 62)).to_bytes(4, "little", signed=True) + data[66:]


assert len(raw) == len(target) and place(raw, 0x64dfb50) == target
assert place(raw, 0x64dfb58) != target
assert place(raw.replace(bytes.fromhex("ba14000000"), bytes.fromhex("ba13000000")), 0x64dfb50) != target
print("raw", sum(x == y for x, y in zip(raw, target)), "placed", len(target),
      "wrong slot and 19-byte comparator rejected")

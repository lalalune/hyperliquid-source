"""Static RE-002 replay from the repository root. No target execution."""
import csv
import hashlib
import io
import json
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PIN = "59807616e1fa2540724bfbac14d7976d7e4a3860"
OLD = {0x16b9880, 0x16b98d0, 0x16cebd0, 0x16ddb60, 0x16f3a40,
       0x1714300, 0x1726770, 0x1732e20, 0x174e5d0, 0x174e620, 0x1757d60}
SLOT = 0x64df4a0
PLT = 0x63f0a50
FIELDS = (13, 36, 63, 71)
MASK = {p+i for p in FIELDS for i in range(4)}


def check(ok, why):
    if not ok:
        raise ValueError(why)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def relative(data, pos, base=0):
    return base + pos + 4 + struct.unpack_from("<i", data, pos)[0]


def build():
    compiler = ["rustc", "+1.95.0"]
    version = subprocess.check_output(compiler + ["-vV"], text=True)
    check(PIN in version and "host: x86_64-unknown-linux-gnu" in version, "compiler")
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        out = Path(tmp) / "probe.o"
        subprocess.run(compiler + ["-Ccodegen-units=1", "-O", "--emit=obj",
                                   HERE / "probe.rs", "-o", out], check=True)
        obj = ELFFile(io.BytesIO(out.read_bytes()))
    rel = obj.get_section_by_name(".rela.text.probe")
    syms = obj.get_section(rel["sh_link"])
    entries = []
    for r in rel.iter_relocations():
        sym = syms.get_symbol(r["r_info_sym"])
        name = sym.name or obj.get_section(sym["st_shndx"]).name
        entries.append((r["r_offset"], r["r_info_type"], r["r_addend"], name))
    print("object relocations", entries)
    helper = entries[0][3]
    check("ops..drop..Drop" in helper and entries == [
        (13, 4, -4, helper), (36, 9, -4, "_rjem_sdallocx"),
        (63, 9, -4, "_rjem_sdallocx"), (71, 4, -4, "_Unwind_Resume")], "RELA")
    body = obj.get_section_by_name(".text.probe").data()
    lsda = obj.get_section_by_name(".gcc_except_table.probe").data()
    check(len(body) == 75 and not any(body[i] for i in MASK), "object extent")
    check(lsda.hex() == "ffff010809083000113a0000", "cleanup range")
    print("probe.hex", body.hex(), "lsda", lsda.hex())
    return body, lsda


def validate(addr, data, exception, helpers):
    check(len(data) == len(source) and all(data[i] == b or i in MASK
          for i, b in enumerate(source)), "nonrelocation")
    check(exception == cleanup, "landing pad")
    helper, tail, unwind_free, resume = [relative(data, p, addr) for p in FIELDS]
    check(helper in helpers, "drop destination")
    check(tail == unwind_free == SLOT, "allocator destination")
    check(resume == PLT, "resume destination")
    return helper


def controls(addr, data, exception, helpers):
    for pos, reason in [(18, "nonrelocation"), (13, "drop destination"),
                        (63, "allocator destination"), (71, "resume destination"),
                        (81, "landing pad")]:
        corrupt = bytearray(data + exception)
        corrupt[pos] ^= 1
        try:
            validate(addr, corrupt[:75], corrupt[75:], helpers)
        except ValueError as e:
            check(str(e) == reason, "wrong rejection")
            print("reject", hex(addr), "body+LSDA offset", pos, reason)
        else:
            raise ValueError("accepted corruption")


raw = Path("artifacts/node/115/hl-node").read_bytes()
check(digest(raw) == SHA, "target")
elf = ELFFile(io.BytesIO(raw))
print("RE-002 #115", SHA, "capstone", capstone.__version__, "pyelftools", elftools.__version__)
inventory = json.loads((HERE.parent / "RE-002-node115-vendor-inventory/inventory.json").read_text())
facts = json.loads((HERE.parent / "RE-002-build-provenance/provenance-115.json").read_text())["facts"]
comment = "rustc version " + inventory["rustc"]
check(inventory["target"]["sha256"] == SHA and comment.encode() in
      elf.get_section_by_name(".comment").data() and PIN.encode() in raw and
      all(any(f["key"] == k and f["value"] == v for f in facts)
          for k, v in [("comment", comment), ("rustc.commit_path", PIN)]), "pins")
dirs = {r["directory"] for r in inventory["vendored"] + inventory["forks"]}
check(not dirs.intersection({"core", "rust-core"}), "inventory changed")
print(comment, PIN, "inventory core/rust-core absent")
source, cleanup = build()
check(source == bytes.fromhex((HERE / "probe.hex").read_text()), "saved probe")
text = elf.get_section_by_name(".text")


def code(a, n):
    check(text["sh_addr"] <= a and a+n <= text["sh_addr"]+text["sh_size"], "text bounds")
    p = a - text["sh_addr"] + text["sh_offset"]
    return raw[p:p+n]


def binding(section, address):
    table = elf.get_section_by_name(section)
    fmt = struct.Struct("<QQq")
    for off, info, addend in fmt.iter_unpack(table.data()):
        if off == address:
            name = elf.get_section(table["sh_link"]).get_symbol(info >> 32).name
            return info & 0xffffffff, name, addend
    raise ValueError(section)


check(binding(".rela.dyn", SLOT) == (8, "", 0x635de30), "sdallocx GOT")
plt = elf.get_section_by_name(".plt")
p = PLT - plt["sh_addr"]
check(0 <= p <= plt["sh_size"]-6, "PLT bounds")
stub = plt.data()[p:p+6]
check(stub[:2] == b"\xff\x25" and binding(".rela.plt", relative(stub, 2, PLT))
      == (7, "_Unwind_Resume", 0), "unwind PLT")
print("GOT 64df4a0 RELATIVE 635de30; PLT 63f0a50 JUMP_SLOT", hex(relative(stub, 2, PLT)), "_Unwind_Resume")
windows = json.loads(Path("research/catalogue/byte-coverage.json").read_text())["windows"]
helpers = set()
for w in windows:
    a = w["start"]
    if a == 0x635de30 or ("hashbrown..raw..RawTable" in w["label"] and
                           w["label"].endswith("4drop17h5cd238454d4d1247E")):
        check(w["relocation_qualified"] and digest(code(a, w["bytes"])) ==
              w["target_body_sha256"], "catalogue binding")
        if a == 0x635de30:
            check(w["label"].endswith("_rjem_sdallocx"), "allocator label")
        else:
            helpers.add(a)

with open("work/index/node-115-fde.tsv") as f:
    rows = {int(r["start_va"], 16): r for r in csv.DictReader(f, delimiter="\t")}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
found = {}
for a, row in rows.items():
    if row["size"] != "75" or row["section"] != ".text":
        continue
    data = code(a, 75)
    if not data.startswith(source[:13]):
        continue
    if data[18:22] != source[18:22]:
        print("excluded size", hex(a), int.from_bytes(data[18:22], "little"))
        continue
    # zPLR, signed PC-relative 4-byte initial location and LSDA pointer.
    fde = int(row["fde_va"], 16)
    cie = fde + 4 - struct.unpack_from("<I", raw, fde+4)[0]
    check(cie == 0x103d604 and raw[cie+8:cie+26].hex() ==
          "017a504c5200017810079b11244b051b1b0c", "CIE")
    check(relative(raw, fde+8)-4 == a and raw[fde+12:fde+17] == bytes([75,0,0,0,4]), "FDE")
    lp = relative(raw, fde+17)-4
    check(lp == int(row["lsda_va"], 16), "LSDA pointer")
    exception = raw[lp:lp+12]
    helper = validate(a, data, exception, helpers)
    check(rows[helper]["size"] == "365", "callee extent")
    ins = list(md.disasm(data, a))
    check(sum(i.size for i in ins) == 75 and [(i.address-a, i.mnemonic) for i in ins
          if i.mnemonic in ("je","call","jmp","ret")] ==
          [(7,"je"),(12,"call"),(34,"jmp"),(47,"ret"),(61,"call"),(70,"call")]
          and ins[4].operands[0].imm == a+40 and any(i.address == a+48 for i in ins), "CFG")
    if not found:
        controls(a, data, exception, helpers)
    found[a] = helper

new = sorted(found.keys() - OLD)
check(OLD <= found.keys() and len(new) == 27, "family count")
check(any(w["start"] == 0x635de30 for w in windows), "allocator missing")
overlap = {a for a in new for w in windows if w["start"] < a+75 and w["end"] > a}
print("prior", len(OLD), "candidates", len(new), "current catalogue overlaps", len(overlap))
print("VA helper raw_equal target_hex")
total = 0
for a in new:
    data = code(a, 75)
    equal = sum(x == y for x, y in zip(data, source))
    total += equal
    print(hex(a), hex(found[a]), equal, data.hex())
print("helpers", len({found[a] for a in new}), "raw_equal_bytes", total,
      "nonrelocation_equal", len(new)*59, "compared", len(new)*75)

"""RE-010 #3914: node #115 system-address predicate 0x421a680, static facts, emulated vectors and a partial rebuild.

The node binary is never executed. Its bytes are read from the pinned ELF; the function body is interpreted by
tools/x86_115.py with memcmp served by a hook. The rebuilt probe (our MIT code) is built twice offline and run for its
own assertions only. Every result is pinned: a change in the target reading, the vectors or the probe residue fails.

    python3 -B research/work-items/RE-010-i3914-system-address-predicate/verify.py [--write]

--write regenerates records.json, probe-body.bin and src/l1-shared/tests/system_address_vectors.tsv.
"""
import hashlib
import io
import json
import random
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402
from x86_115 import RAX, RDI, RDX, RSI, Machine, load_image  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x421a680, 0x421a732
SLOT = 0x64e7b70            # R_X86_64_RELATIVE -> START, the only way the rest of the node reaches the body
MEMCMP_GOT = 0x64dfb50      # R_X86_64_GLOB_DAT memcmp@GLIBC_2.2.5
CONST_LOW, CONST_HIGH = 0x450f20, 0x451390
VECTORS = ROOT / "src/l1-shared/tests/system_address_vectors.tsv"
CARGO = ["cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release", "-q"]
PROBE_SYMBOL = "17is_system_address17h"
HOOK = 0xC0DE0000


def require(cond, message):
    if not cond:
        raise SystemExit("FAIL: " + message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def model(address):
    """Independent reading of the body (see README): equal to 0x22 * 20, or in [0x20 0.. 0, 0x20 0.. 0x01869f)."""
    low = b"\x20" + bytes(19)
    high = b"\x20" + bytes(11) + (99_999).to_bytes(8, "big")
    return address == b"\x22" * 20 or low <= address < high


# ---------------------------------------------------------------------------------------------- target facts

def facts(image):
    blob = image.blob
    require(digest(blob) == SHA, "wrong target")
    require(image.exact_fde(START) == (START, END), "FDE extent")
    elf = ELFFile(io.BytesIO(blob))
    body = bytes(blob[image.offset(START):image.offset(START) + END - START])
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    insns = list(md.disasm(body, START))
    require(sum(i.size for i in insns) == len(body), "disassembly covers the FDE")
    rip = []
    for i in insns:
        m = re.search(r"\[rip ([+-]) 0x([0-9a-f]+)\]", i.op_str)
        if m:
            disp = int(m.group(2), 16) * (1 if m.group(1) == "+" else -1)
            rip.append((i.address - START, i.mnemonic, i.address + i.size + disp))
    require([(m, d) for _, m, d in rip] == [("pcmpeqb", CONST_HIGH), ("pcmpeqb", CONST_LOW),
                                            ("call", MEMCMP_GOT), ("call", MEMCMP_GOT)], "rip-relative operands")
    rodata = elf.get_section_by_name(".rodata")
    for va in (CONST_LOW, CONST_HIGH):
        require(rodata["sh_addr"] <= va < rodata["sh_addr"] + rodata["sh_size"], ".rodata constant")
    low = bytes(blob[image.offset(CONST_LOW):image.offset(CONST_LOW) + 16])
    high = bytes(blob[image.offset(CONST_HIGH):image.offset(CONST_HIGH) + 16])
    require(low == b"\x22" * 16 and high == b"\x22" * 4 + bytes(12), "0x22 constants")
    dynsym = elf.get_section_by_name(".dynsym")
    rel = {r["r_offset"]: r for r in elf.get_section_by_name(".rela.dyn").iter_relocations()}
    r = rel[MEMCMP_GOT]
    require(r["r_info_type"] == 6 and dynsym.get_symbol(r["r_info_sym"]).name == "memcmp", "memcmp GOT")
    relative = image.relative()
    require([s for s, v in relative.items() if v == START] == [SLOT], "one RELATIVE slot")
    # Immediate stores that build the two 20-byte bounds at rsp+8 and rsp+0x1c.
    require(body.count(bytes.fromhex("48b8000000000001869f")) == 1, "big-endian 99999 tail immediate")
    require(body.count(bytes.fromhex("c644241c20")) == 1 and body.count(bytes.fromhex("c644240820")) == 1,
            "0x20 prefix bytes of both bounds")
    # Callers: every `call [rip+disp]` in .text that loads the slot.
    text_va, text = image.text_bytes()
    callers = []
    for m in re.finditer(rb"\xff\x15", text):
        at = m.start()
        disp, = struct.unpack_from("<i", text, at + 2)
        if text_va + at + 6 + disp == SLOT:
            callers.append(hex(text_va + at))
    callers_fde = sorted({hex(image.fde(int(c, 16))[0]) for c in callers})
    listing = [dict(offset=i.address - START, bytes=bytes(i.bytes).hex(), text=f"{i.mnemonic} {i.op_str}".strip())
               for i in insns]
    return dict(target_sha256=SHA, fde=[hex(START), hex(END)], size=END - START, body_sha256=digest(body),
                instructions=len(insns), rip_operands=[dict(offset=o, mnemonic=m, target=hex(d)) for o, m, d in rip],
                constants={hex(CONST_LOW): low.hex(), hex(CONST_HIGH): high.hex()},
                memcmp_got=hex(MEMCMP_GOT), slot=hex(SLOT), slot_call_sites=callers, caller_fdes=callers_fde,
                listing=listing), body


# ---------------------------------------------------------------------------------------------- emulation

def vectors():
    out = []
    hype = b"\x22" * 20
    out.append(hype)
    for i in range(20):
        for delta in (1, 0xff):
            b = bytearray(hype)
            b[i] = (b[i] + delta) & 0xff
            out.append(bytes(b))
    def token(k):
        return b"\x20" + bytes(11) + k.to_bytes(8, "big")
    for k in (0, 1, 2, 255, 256, 65_535, 65_536, 99_997, 99_998, 99_999, 100_000, 1 << 32, (1 << 64) - 1):
        out.append(token(k))
    out += [bytes(20), b"\xff" * 20, b"\x1f" + b"\xff" * 19, b"\x21" + bytes(19), b"\x20" * 20]
    for i in range(1, 12):               # a nonzero middle byte puts the address above the upper bound
        b = bytearray(token(5))
        b[i] = 1
        out.append(bytes(b))
    rng = random.Random(3914)
    for _ in range(200):
        out.append(token(rng.randrange(0, 200_000)))
    for _ in range(200):
        out.append(bytes(rng.randrange(256) for _ in range(20)))
    for _ in range(100):
        b = bytearray(token(rng.randrange(0, 99_999)))
        b[rng.randrange(20)] ^= 1 << rng.randrange(8)
        out.append(bytes(b))
    return out


def memcmp_hook(sign_only):
    def hook(m):
        a = m.memory.bytes_at(m.regs[RDI], m.regs[RDX])
        b = m.memory.bytes_at(m.regs[RSI], m.regs[RDX])
        require(m.regs[RDX] == 20, "memcmp length")
        diff = next(((x - y) for x, y in zip(a, b) if x != y), 0)
        if sign_only:
            diff = (diff > 0) - (diff < 0)
        m.regs[RAX] = diff & 0xFFFFFFFFFFFFFFFF
    return hook


def emulate(image, addresses, sign_only=False, patches=None, statics=None):
    m = Machine(image, patches)
    m.memory.statics[MEMCMP_GOT] = HOOK
    m.slots[HOOK] = memcmp_hook(sign_only)
    for va, value in (statics or {}).items():
        m.memory.statics[va] = value
    out = []
    for a in addresses:
        m.memory.reset(64)
        m.memory.put_bytes(x86_115.HEAP_BASE, a)
        out.append(m.run(START, {RDI: x86_115.HEAP_BASE}) & 0xff)
    return out, len(m.seen)


def mutants(body):
    """One-byte target mutations that a correct vector set must expose (a control of the vectors, not of the node)."""
    find = lambda pattern: START + body.index(bytes.fromhex(pattern))
    rows = []
    at = find("48b8000000000001869f") + 2 + 5    # 0x01 of the 0x01869f tail -> 0x00 (bound 0x869f)
    rows.append(("upper bound 0x01869f -> 0x00869f", dict(patches={at: 0x00})))
    at = find("c644241c20") + 4                  # upper bound first byte 0x20 -> 0x21
    rows.append(("upper bound prefix 0x20 -> 0x21", dict(patches={at: 0x21})))
    at = find("c644240820") + 4                  # lower bound first byte 0x20 -> 0x1f
    rows.append(("lower bound prefix 0x20 -> 0x1f", dict(patches={at: 0x1f})))
    at = find("7f1f")                            # jg -> jge on the lower-bound memcmp
    rows.append(("lower test jg -> jge", dict(patches={at: 0x7d})))
    at = find("c1e81f")                          # shr eax,31 -> shr eax,30 (keeps 2 bits)
    rows.append(("upper test shr 31 -> 30", dict(patches={at + 2: 0x1e})))
    at = find("b001c3")                          # equality arm returns 0
    rows.append(("equality arm returns 0", dict(patches={at + 1: 0x00})))
    rows.append(("rodata 0x22 byte 3 -> 0x23", dict(statics={CONST_LOW: int.from_bytes(b"\x22\x22\x22\x23" + b"\x22" * 12, "little")})))
    return rows


# ---------------------------------------------------------------------------------------------- probe

def probe(target_body):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        results = []
        for name in ("first", "second"):
            subprocess.run(CARGO + ["--manifest-path", str(HERE / "probe/Cargo.toml"), "--target-dir",
                                    str(Path(tmp) / name), "--", "-Clink-arg=-Wl,--emit-relocs"], check=True)
            exe = Path(tmp) / name / "release/system_address_probe"
            behavior = subprocess.run([str(exe)], check=True, capture_output=True, text=True).stdout.strip()
            data = exe.read_bytes()
            elf = ELFFile(io.BytesIO(data))
            sym, = [s for s in elf.get_section_by_name(".symtab").iter_symbols()
                    if s["st_info"]["type"] == "STT_FUNC" and PROBE_SYMBOL in s.name]
            start, size = sym["st_value"], sym["st_size"]
            off, = elf.address_offsets(start, size)
            body = data[off:off + size]
            symtab = elf.get_section_by_name(".symtab")
            fields = []
            for r in elf.get_section_by_name(".rela.text").iter_relocations():
                o = r["r_offset"] - start
                if 0 <= o < size:
                    fields.append(dict(offset=o, type=r["r_info_type"], addend=r["r_addend"],
                                       symbol=symtab.get_symbol(r["r_info_sym"]).name))
            results.append((body, sorted(fields, key=lambda f: f["offset"]), behavior))
    require(results[0] == results[1], "probe build drift")
    body, fields, behavior = results[0]
    require(behavior == "probe behavior ok", "probe assertions")
    masked = set()
    for f in fields:
        masked.update(range(f["offset"], f["offset"] + 4))
    same_len = len(body) == len(target_body)
    differ = [i for i in range(min(len(body), len(target_body))) if body[i] != target_body[i] and i not in masked]
    raw_equal = sum(a == b for a, b in zip(body, target_body))
    return body, dict(size=len(body), extent_match=same_len, relocation_fields=fields,
                      masked_bytes=len(masked), raw_equal=raw_equal,
                      non_relocation_compared=min(len(body), len(target_body)) - len(masked),
                      non_relocation_differences=differ, relocation_qualified=same_len and not differ,
                      body_sha256=digest(body), builds=2)


# ---------------------------------------------------------------------------------------------- main

def main():
    write = "--write" in sys.argv
    image = load_image()
    record, body = facts(image)
    addresses = vectors()
    expected = [int(model(a)) for a in addresses]
    got, seen = emulate(image, addresses)
    require(got == expected, "emulation disagrees with the model at %r" % [
        addresses[i].hex() for i, (g, e) in enumerate(zip(got, expected)) if g != e][:4])
    sign_only, _ = emulate(image, addresses, sign_only=True)
    require(sign_only == got, "result depends on more than the memcmp sign")
    require(seen == record["instructions"], "every target instruction executed (%d of %d)" % (seen, record["instructions"]))
    caught = []
    for label, kw in mutants(body):
        out, _ = emulate(image, addresses, **kw)
        diff = sum(a != b for a, b in zip(out, got))
        require(diff > 0, "mutant survived: " + label)
        caught.append(dict(mutant=label, changed_vectors=diff))
    tsv = "".join("%s\t%d\n" % (a.hex(), r) for a, r in zip(addresses, got)).encode()
    probe_body, comparison = probe(body)
    record.update(vectors=dict(count=len(addresses), true=sum(got), false=len(got) - sum(got),
                               executed_instructions=seen, sign_only_memcmp_same=True,
                               file=VECTORS.relative_to(ROOT).as_posix(), file_sha256=digest(tsv)),
                  mutation_controls=caught,
                  probe=dict(status="partial, not registered", source="probe/src/main.rs",
                             rustc=subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip(),
                             comparison=comparison))
    out = (json.dumps(record, indent=1) + "\n").encode()
    for path, data in ((HERE / "records.json", out), (VECTORS, tsv), (HERE / "probe-body.bin", probe_body)):
        if write:
            path.write_bytes(data)
        require(path.read_bytes() == data, "drift in %s" % path.relative_to(ROOT))
    print("target", hex(START), hex(END), record["body_sha256"])
    print("callers", len(record["slot_call_sites"]), "call sites in", len(record["caller_fdes"]), "FDEs")
    print("vectors", len(addresses), "true", sum(got), "all instructions executed", seen)
    print("mutants caught", len(caught), "of", len(caught))
    c = comparison
    print("probe", c["size"], "B extent_match", c["extent_match"], "raw_equal", c["raw_equal"],
          "relocation fields", len(c["relocation_fields"]), "non-relocation differences", len(c["non_relocation_differences"]),
          "relocation_qualified", c["relocation_qualified"])


if __name__ == "__main__":
    main()

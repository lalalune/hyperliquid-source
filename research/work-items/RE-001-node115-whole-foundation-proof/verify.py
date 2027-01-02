"""Offline node 115 bounded diagnostic closure. Run from repository root."""
import bisect
import argparse
import hashlib
import io
import json
import re
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")
parser = argparse.ArgumentParser()
parser.add_argument("--snapshot", action="store_true", help="also require base revision registration state")
snapshot = parser.parse_args().snapshot
packet = Path(__file__).resolve().parent
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
node = Path("artifacts/node/115/hl-node").read_bytes()
if not (hashlib.sha256(node).hexdigest() == digest):
    raise AssertionError()
print(digest, "capstone", capstone.__version__, "pyelftools", elftools.__version__)
elf = ELFFile(io.BytesIO(node))
text = elf.get_section_by_name(".text")
bias = text["sh_addr"] - text["sh_offset"]
if not (bias == 4096):
    raise AssertionError()
rela = {a: v for a, t, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()) if t == 8}
frames = {}
for line in Path("work/index/node-115-fde.tsv").read_text().splitlines()[1:]:
    a, end, size, section, record, cie, *_ = line.split("\t")
    if section == ".text":
        frames[int(a, 16)] = int(size), int(record, 16), int(cie, 16)
starts = sorted(frames)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def body(a):
    size, pos, cie = frames[a]
    length, back, delta, span = struct.unpack_from("<IIiI", node, pos)
    if not (length >= 13 and pos + 4 - back == cie):
        raise AssertionError()
    if not ((pos + 8 + delta, span) == (a, size)):
        raise AssertionError()
    return node[a-bias:a-bias+size]


def decode(a):
    raw = body(a)
    ins = list(md.disasm(raw, a))
    if not (sum(i.size for i in ins) == len(raw)):
        raise AssertionError(hex(a))
    return ins


def ref(a, data, off):
    return a + off + 4 + struct.unpack_from("<i", data, off)[0]


def build():
    rust = ["rustc", "+1.95.0"]
    print(subprocess.check_output(rust + ["-V"], text=True).strip())
    with tempfile.TemporaryDirectory(dir="work") as out:
        subprocess.run(rust + ["--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes",
                       "-Clto=thin", "-Ccodegen-units=1", "-Csave-temps",
                       "-Csymbol-mangling-version=v0", str(packet/"probe.rs"), "--out-dir", out], check=True)
        obj, = Path(out).glob("probe.probe.*.rcgu.o")
        return ELFFile(io.BytesIO(obj.read_bytes()))


obj = build()
symbols = obj.get_section_by_name(".symtab")


def relocations(sec):
    table = obj.get_section_by_name(".rela" + sec.name)
    result = {}
    for rel in table.iter_relocations() if table else []:
        sym = symbols.get_symbol(rel["r_info_sym"])
        k = rel["r_info_type"]
        if not (rel["r_addend"] == (0 if k == 1 else -4)):
            raise AssertionError()
        result[rel["r_offset"]] = (k, sym)
    return result


def section(sym):
    return obj.get_section(sym["st_shndx"])


def compare(raw, sec):
    rebuilt = sec.data()
    if not (len(raw) == len(rebuilt)):
        raise AssertionError()
    excluded = set()
    for off, (kind, _) in relocations(sec).items():
        if not (kind in (2, 9)):
            raise AssertionError()
        excluded.update(range(off, off+4))
    diff = {n for n, (x, y) in enumerate(zip(raw, rebuilt)) if x != y}
    if not (diff <= excluded):
        raise AssertionError((sec.name, sorted(diff - excluded)))
    return len(raw)-len(diff)


probes = [s for s in obj.iter_sections() if s.name.startswith(".text.") and "LimitedDisplay" in s.name]
if not (len(probes) == 8):
    raise AssertionError()
adapter = next(s for s in probes if "UsdcNtli" in s.name)
links = relocations(adapter)
if not ([(o, k) for o, (k, _) in links.items()] == [(26, 2), (38, 2), (45, 2), (61, 9), (103, 2)]):
    raise AssertionError()
if not ("4core3fmt5write" in links[61][1].name):
    raise AssertionError()
for off, va, expected in [(45, 0x43b857, b"\xc0\0"), (103, 0x7c7014, b"[...]")]:
    sym = links[off][1]
    start = sym["st_value"]
    if not (section(sym).data()[start:start+len(expected)] == expected == node[va:va+len(expected)]):
        raise AssertionError()

vtable = 0x6482698
vt = section(links[38][1])
if not (vt.data()[:24] == node[vtable-8192:vtable-8192+24] == struct.pack("<QQQ", 0, 16, 8)):
    raise AssertionError()
if not (not any(vtable <= a < vtable+24 for a in rela)):
    raise AssertionError()
slots = relocations(vt)
if not (list(slots) == [24, 32, 40]):
    raise AssertionError()
for off, name, va in zip(slots, ["write_str", "write_char", "write_fmt"], [0x14cd3b0, 0x41c6bb0, 0x41c6cf0]):
    kind, sym = slots[off]
    method = section(sym)
    if not (kind == 1 and name in method.name and rela[vtable+off] == va):
        raise AssertionError()
    raw = body(va)
    print(name, hex(va), "raw equal", compare(raw, method), "/", len(raw))
    if off == 40:
        if not ([ref(va, raw, n) for n in relocations(method)] == [vtable, 0x64df6f0]):
            raise AssertionError()
    else:
        if not (not relocations(method)):
            raise AssertionError()
if not (rela[0x64df6f0] == 0x1680500):
    raise AssertionError()

# Select by writer reference before looking at registration or adjacency.
family = {}
for a, (size, _, _) in frames.items():
    if size != 120:
        continue
    raw = body(a)
    if raw[35:38] == b"\x48\x8d\x35" and ref(a, raw, 38) == vtable:
        family[a] = ref(a, raw, 26)
print("family", len(family))
catalogue = json.loads(Path("research/catalogue/byte-coverage.json").read_bytes())["windows"]
registered = {v["start"]: v["component"] for v in catalogue if v["target"] == "node115"}
mapped = {int(l.split()[0], 16) for l in (packet.parent/"RE-001-node115-foundation-mapped-inventory/inventory.tsv").read_text().splitlines()[1:]}
for a, cb in sorted(family.items()):
    raw = body(a)
    ins = decode(a)
    if not ([(i.mnemonic, i.operands[0].imm-a) for i in ins if i.group(capstone.CS_GRP_JUMP)] == [("jne",115), ("je",88)]):
        raise AssertionError()
    if not ([i.address-a for i in ins if i.mnemonic == "ret"] == [87,119]):
        raise AssertionError()
    if not ([(i.address-a,i.op_str) for i in ins if i.mnemonic == "call"][-1] == (112,"qword ptr [rax + 0x18]")):
        raise AssertionError()
    if not ([ref(a, raw, n) for n in (38,45,61,103)] == [vtable,0x43b857,0x64df6f0,0x7c7014]):
        raise AssertionError()
    if a == 0x41ca900:
        print(hex(a),registered.get(a), "indirect callback", hex(cb), hex(rela[cb]), "excluded")
        if not (raw[23:26] == b"\x48\x8b\x05" and rela[cb] == 0x1688720):
            raise AssertionError()
        continue
    score = compare(raw, adapter)
    for probe in probes:
        if not (compare(raw, probe) == score):
            raise AssertionError()
    print(hex(a), registered.get(a,"open"), "mapped", int(a in mapped), "raw", score, "/120 callback", hex(cb), len(body(cb)), registered.get(cb,"open"))

# Resolve instruction-boundary address uses and the first consuming call.
if not (len(family) == 22):
    raise AssertionError()
print("wrapper object",hashlib.sha256(adapter.data()).hexdigest(),"relocations",list(links))
sites = {}
for m in re.finditer(rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", text.data()):
    pc = text["sh_addr"] + m.start()
    target = pc + 7 + struct.unpack_from("<i", node, pc-bias+3)[0]
    if target in family:
        owner = starts[bisect.bisect_right(starts, pc)-1]
        sites.setdefault(owner, {})[pc] = target
if not (len(sites) == 13 and sum(map(len,sites.values())) == 72):
    raise AssertionError()
print("LEA sites",sum(map(len,sites.values())), "caller FDEs",len(sites))
calls = {}
fields = {
    0x41ca180: ["asset_and_side_to_adl_requirements"],
    0x41ca200: ["total_shortfall", "commission_usd"],
    0x41ca280: ["spot_oracle_px"],
    0x41ca380: ["elapsed"],
    0x41ca400: ["args"],
    0x41ca480: ["spot_oracle_px"],
    0x41ca500: ["position_index"],
    0x41ca600: ["discounted_fee", "max_fee", "ntli"],
    0x41ca680: ["user_state"],
    0x41ca880: ["account_value", "ledger_change"],
    0x41ca980: ["user"],
    0x41caa00: ["token"],
    0x41caa80: ["perp", "asset"],
    0x41cab00: ["borrow_state.mint_cap", "borrow_state.user_mint_cap"],
    0x41cab80: ["liquidatable"],
    0x41cac00: ["position"],
}
candidates = set(fields)
if not (candidates <= family.keys()):
    raise AssertionError()
if snapshot:
    if not (candidates == set(family) - registered.keys()):
        raise AssertionError()
    print("checking base registry overlaps")
    registry = json.loads(Path("research/byte-windows.json").read_bytes())
    for source in [None] + registry["shards"]:
        rows = registry["windows"] if source is None else json.loads(Path(source).read_bytes())["windows"]
        for row in rows:
            if row.get("target") == "node115" and row["start"] < max(family)+120 and row["end"] > min(family):
                if not (not any(row["start"] < a+120 and row["end"] > a for a in candidates)):
                    raise AssertionError(row["id"])
for owner, uses in sites.items():
    code = decode(owner)
    indexes = {i.address: n for n,i in enumerate(code)}
    for pc, target in uses.items():
        n = indexes[pc]
        i = code[n]
        if not (i.mnemonic == "lea" and i.address+i.size+i.disp == target):
            raise AssertionError()
        end = next(j for j in range(n+1,len(code)) if code[j].mnemonic == "call")
        call = code[end]
        window = code[n+1:end]
        if target not in candidates:
            continue
        if not (not any(u.group(capstone.CS_GRP_JUMP) for u in window)):
            raise AssertionError()
        sink = rela[call.address+call.size+call.disp]
        if not (sink in (0x141e3a0, 0x5c9b830)):
            raise AssertionError()
        template, args = window[-2:]
        if template.op_str.startswith("rdi, [rsp"):
            template = window[-3]
        if not (template.mnemonic == "lea" and "rip" in template.op_str):
            raise AssertionError()
        if not (template.op_str.startswith("rdi," if sink == 0x5c9b830 else "rsi,")):
            raise AssertionError()
        ptr = template.address+template.size+template.disp
        if args.op_str == "rdx, r12":
            definition = next(u for u in reversed(code[:end]) if u.op_str.startswith("r12,"))
            if not ((definition.mnemonic, definition.op_str) == ("lea","r12, [rsp + 0x90]")):
                raise AssertionError()
            base = 0x90
        else:
            if not (args.mnemonic == "lea" and "[rsp +" in args.op_str):
                raise AssertionError()
            base = args.disp
        # Rust fmt template subset used here: short literal or default argument.
        labels = []
        literal = ""
        while node[ptr]:
            tag = node[ptr]
            ptr += 1
            if tag == 0xc0:
                labels.append(literal.split("[")[-1].removesuffix(": "))
                literal = ""
            else:
                if not (0 < tag < 128):
                    raise AssertionError()
                literal = node[ptr:ptr+tag].decode()
                ptr += tag
        store = window[0]
        if not (store.mnemonic == "mov" and "[rsp +" in store.op_str):
            raise AssertionError()
        if not (store.operands[1].reg == i.operands[0].reg):
            raise AssertionError()
        index, rem = divmod(store.disp-base, 16)
        if not (rem == 8 and 0 <= index < len(labels)):
            raise AssertionError()
        label = labels[index]
        if not (not any(u.mnemonic == "mov" and u.op_str.startswith("qword ptr [rsp") and u.disp == store.disp for u in window[1:])):
            raise AssertionError()
        if not (label in fields[target]):
            raise AssertionError((hex(target),label))
        calls.setdefault(call.address, []).append(f"{pc:x}->{target:x}/{label}")
if not (len(calls) == 17 and sum(map(len, calls.values())) == 35):
    raise AssertionError()
if not ({x for group in sites.values() for x in group.values()} == family.keys()):
    raise AssertionError()
for call, rows in calls.items():
    print(f"sink {call:x}", *rows)

# Retain the instruction scheduling mismatch for the numeric callbacks.
for name, wrapper, number in [("3Ntl",0x41ca200,0x1689420), ("4Ntli",0x41ca880,0x1689590),
                              ("8UsdcNtli",0x41ca600,0x1689590)]:
    outer, = [s for s in probes if name in s.name]
    inner = section(relocations(outer)[26][1])
    a = family[wrapper]
    raw = body(a)
    if not (len(raw) == len(inner.data()) == 199):
        raise AssertionError()
    ri = relocations(inner)
    dest = [i.address+i.size+i.disp for i in decode(a) if "rip" in i.op_str]
    text_at, string_fn, num_slot, fmt1, got1, perp, fmt2, got2, close = dest
    if not (node[text_at:text_at+len(name)-1] == name[1:].encode()):
        raise AssertionError()
    if not (string_fn == 0x46dd7f0 and rela[num_slot] == number):
        raise AssertionError()
    if not (got1 == got2 == 0x64df6f0 and node[close] == ord(")")):
        raise AssertionError()
    if not (node[fmt1:fmt1+5] == b"\xc0\x01(\xc0\0" and node[fmt2:fmt2+5] == b"\x02, \xc0\0"):
        raise AssertionError()
    if not (node[rela[perp]:rela[perp]+4] == b"Perp" and struct.unpack_from("<Q",node,perp-8192+8)[0] == 4):
        raise AssertionError()
    if not (list(ri)[3:] == [93,110,124,141,158,169]):
        raise AssertionError()
    diff = [n for n,(x,y) in enumerate(zip(raw,inner.data())) if x != y and not any(o <= n < o+4 for o in ri)]
    if not (diff and max(diff) < 90):
        raise AssertionError()
    # Diagnose the mismatch without relaxing the byte comparison above.
    # Compare decoded instructions, retaining registers and stack displacements.
    def instructions(code):
        return [(u.mnemonic, u.op_str.split("[rip")[0] if "[rip" in u.op_str else u.op_str)
                for u in code]

    built = instructions(md.disasm(inner.data(), a))
    actual = instructions(decode(a))
    if name == "8UsdcNtli":
        if not (actual == built[:7] + built[19:21] + built[7:19] + built[21:]):
            raise AssertionError()
    else:
        if not (actual == built[:6] + built[7:10] + built[6:7] + built[10:]):
            raise AssertionError()
    # Reconcile object strings and referenced code symbols in operand order.
    operands = [sym for _, sym in ri.values()]
    for index, literal in [(0, name[1:].encode()), (3, node[fmt1:fmt1+5]),
                           (6, node[fmt2:fmt2+5]), (8, b")")]:
        sym = operands[index]
        pos = sym["st_value"]
        if not (section(sym).data()[pos:pos+len(literal)] == literal):
            raise AssertionError()
    if not (("3impy" if number == 0x1689420 else "3impx") in operands[2].name):
        raise AssertionError()
    if not (all("4core3fmt5write" in operands[j].name for j in (4, 7))):
        raise AssertionError()
    if not (compare(body(string_fn),section(operands[1])) >= 15):
        raise AssertionError()
    if not (rela[ref(string_fn,body(string_fn),15)] == 0x167fa70):
        raise AssertionError()
    pair = section(operands[5])
    if not (pair.data()[8:16] == struct.pack("<Q",4)):
        raise AssertionError()
    string = relocations(pair)[0][1]
    if not (section(string).data()[string["st_value"]:][:4] == b"Perp"):
        raise AssertionError()
    print(name[1:], hex(a), "unmatched outside object relocations",len(diff),"last difference",max(diff))


def check_link(raw):
    compare(raw,adapter)
    if not (ref(0x41ca600,raw,26) == 0x46dc8b0):
        raise AssertionError("wrong fee callback")


check_link(body(0x41ca600))
for offset in (26, 71):
    bad = bytearray(body(0x41ca600))
    if offset == 26:
        struct.pack_into("<i",bad,26,0x46dcc40-0x41ca600-30)
        compare(bad,adapter)
    else:
        bad[offset] ^= 1
    try:
        check_link(bad)
    except AssertionError as error:
        if offset == 26:
            if not (str(error) == "wrong fee callback"):
                raise AssertionError()
        print("rejected", "redirect to Ntli" if offset == 26 else "flipped error branch")
    else:
        raise AssertionError("accepted corruption")

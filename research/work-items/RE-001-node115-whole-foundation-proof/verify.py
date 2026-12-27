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

EXPECTED_OFFLINE_LOG_EXACT = ['a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 capstone 5.0.7 pyelftools 0.32', 'rustc 1.95.0 (59807616e 2026-04-14)', 'write_str 0x14cd3b0 raw equal 73 / 73', 'write_char 0x41c6bb0 raw equal 251 / 251', 'write_fmt 0x41c6cf0 raw equal 11 / 19', 'family 22', '0x41ca180 open mapped 0 raw 100 /120 callback 0x3c4c600 519 open', '0x41ca200 open mapped 0 raw 101 /120 callback 0x46dcd10 199 open', '0x41ca280 open mapped 0 raw 100 /120 callback 0x3f14580 199 open', '0x41ca300 foundation mapped 1 raw 101 /120 callback 0x46dd360 53 foundation', '0x41ca380 open mapped 1 raw 101 /120 callback 0x46dd3a0 575 abci', '0x41ca400 open mapped 1 raw 100 /120 callback 0x36ccc20 590 fees', '0x41ca480 open mapped 1 raw 101 /120 callback 0x4529b00 344 foundation', '0x41ca500 open mapped 1 raw 100 /120 callback 0x3c4cda0 217 risk', '0x41ca580 foundation mapped 1 raw 101 /120 callback 0x46dc810 127 foundation', '0x41ca600 open mapped 1 raw 101 /120 callback 0x46dc8b0 199 open', '0x41ca680 open mapped 1 raw 101 /120 callback 0x44dbab0 165 vaults', '0x41ca700 foundation mapped 1 raw 101 /120 callback 0x46dcde0 421 foundation', '0x41ca780 foundation mapped 1 raw 101 /120 callback 0x46dcde0 421 foundation', '0x41ca800 abci mapped 0 raw 101 /120 callback 0x44dbc00 20 action-wire', '0x41ca880 open mapped 0 raw 101 /120 callback 0x46dcc40 199 open', '0x41ca900 abci indirect callback 0x64e0120 0x1688720 excluded', '0x41ca980 open mapped 0 raw 101 /120 callback 0x4228a70 71 open', '0x41caa00 open mapped 0 raw 101 /120 callback 0x4228ac0 296 assets', '0x41caa80 open mapped 0 raw 100 /120 callback 0x38db4d0 296 assets', '0x41cab00 open mapped 0 raw 101 /120 callback 0x43506c0 145 open', '0x41cab80 open mapped 0 raw 101 /120 callback 0x42287a0 256 risk', '0x41cac00 open mapped 0 raw 101 /120 callback 0x44dbc30 191 risk', 'wrapper object 6b3f8bb3c43e4c6f6f2d38f38eb991aec1b5ee767714723829301f72b2d12a89 relocations [26, 38, 45, 61, 103]', 'LEA sites 72 caller FDEs 13', 'checking base registry overlaps', 'sink 369fc24 369fb73->41caa00/token', 'sink 369fd1f 369fccb->41caa00/token 369fce7->41cab00/borrow_state.mint_cap', 'sink 369fe1a 369fdc6->41caa00/token 369fde2->41cab00/borrow_state.user_mint_cap', 'sink 3876502 38764b6->41ca400/args 38764e2->41ca600/discounted_fee', 'sink 38767a6 387675a->41ca400/args 3876786->41ca600/max_fee', 'sink 38768ca 387687e->41ca400/args 3876894->41ca600/ntli', 'sink 38769bb 387696f->41ca400/args 3876985->41ca600/ntli', 'sink 38b777a 38b7701->41caa80/perp 38b773c->41ca280/spot_oracle_px', 'sink 38b79ec 38b7992->41caa80/perp 38b79ae->41ca480/spot_oracle_px', 'sink 446c889 446c863->41cab80/liquidatable', 'sink 446d54c 446d4ef->41ca200/total_shortfall 446d526->41ca180/asset_and_side_to_adl_requirements', 'sink 446d60a 446d5e4->41ca200/total_shortfall', 'sink 446f329 446f2b0->41ca980/user 446f2cf->41ca500/position_index 446f2ee->41ca880/account_value', 'sink 446f57f 446f51b->41ca980/user 446f53a->41ca500/position_index 446f559->41cac00/position', 'sink 446f878 446f7f8->41ca980/user 446f814->41ca500/position_index 446f833->41caa80/asset 446f852->41cac00/position', 'sink 44aa35c 44aa2cd->41ca880/ledger_change 44aa304->41ca200/commission_usd 44aa33b->41ca680/user_state', 'sink 457d3cf 457d3b7->41ca380/elapsed', 'Ntl 0x46dcd10 unmatched outside object relocations 18 last difference 35', 'Ntli 0x46dcc40 unmatched outside object relocations 18 last difference 35', 'UsdcNtli 0x46dc8b0 unmatched outside object relocations 59 last difference 89', 'rejected redirect to Ntli', 'rejected flipped error branch']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')


if not __debug__:
    raise SystemExit("assertions required")
parser = argparse.ArgumentParser()
parser.add_argument("--snapshot", action="store_true", help="also require base revision registration state")
snapshot = parser.parse_args().snapshot
packet = Path(__file__).resolve().parent
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
node = Path("artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(node).hexdigest() == digest
print(digest, "capstone", capstone.__version__, "pyelftools", elftools.__version__)
elf = ELFFile(io.BytesIO(node))
text = elf.get_section_by_name(".text")
bias = text["sh_addr"] - text["sh_offset"]
assert bias == 4096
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
    assert length >= 13 and pos + 4 - back == cie
    assert (pos + 8 + delta, span) == (a, size)
    return node[a-bias:a-bias+size]


def decode(a):
    raw = body(a)
    ins = list(md.disasm(raw, a))
    assert sum(i.size for i in ins) == len(raw), hex(a)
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
        assert rel["r_addend"] == (0 if k == 1 else -4)
        result[rel["r_offset"]] = (k, sym)
    return result


def section(sym):
    return obj.get_section(sym["st_shndx"])


def compare(raw, sec):
    rebuilt = sec.data()
    assert len(raw) == len(rebuilt)
    excluded = set()
    for off, (kind, _) in relocations(sec).items():
        assert kind in (2, 9)
        excluded.update(range(off, off+4))
    diff = {n for n, (x, y) in enumerate(zip(raw, rebuilt)) if x != y}
    assert diff <= excluded, (sec.name, sorted(diff - excluded))
    return len(raw)-len(diff)


probes = [s for s in obj.iter_sections() if s.name.startswith(".text.") and "LimitedDisplay" in s.name]
assert len(probes) == 8
adapter = next(s for s in probes if "UsdcNtli" in s.name)
links = relocations(adapter)
assert [(o, k) for o, (k, _) in links.items()] == [(26, 2), (38, 2), (45, 2), (61, 9), (103, 2)]
assert "4core3fmt5write" in links[61][1].name
for off, va, expected in [(45, 0x43b857, b"\xc0\0"), (103, 0x7c7014, b"[...]")]:
    sym = links[off][1]
    start = sym["st_value"]
    assert section(sym).data()[start:start+len(expected)] == expected == node[va:va+len(expected)]

vtable = 0x6482698
vt = section(links[38][1])
assert vt.data()[:24] == node[vtable-8192:vtable-8192+24] == struct.pack("<QQQ", 0, 16, 8)
assert not any(vtable <= a < vtable+24 for a in rela)
slots = relocations(vt)
assert list(slots) == [24, 32, 40]
for off, name, va in zip(slots, ["write_str", "write_char", "write_fmt"], [0x14cd3b0, 0x41c6bb0, 0x41c6cf0]):
    kind, sym = slots[off]
    method = section(sym)
    assert kind == 1 and name in method.name and rela[vtable+off] == va
    raw = body(va)
    print(name, hex(va), "raw equal", compare(raw, method), "/", len(raw))
    if off == 40:
        assert [ref(va, raw, n) for n in relocations(method)] == [vtable, 0x64df6f0]
    else:
        assert not relocations(method)
assert rela[0x64df6f0] == 0x1680500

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
    assert [(i.mnemonic, i.operands[0].imm-a) for i in ins if i.group(capstone.CS_GRP_JUMP)] == [("jne",115), ("je",88)]
    assert [i.address-a for i in ins if i.mnemonic == "ret"] == [87,119]
    assert [(i.address-a,i.op_str) for i in ins if i.mnemonic == "call"][-1] == (112,"qword ptr [rax + 0x18]")
    assert [ref(a, raw, n) for n in (38,45,61,103)] == [vtable,0x43b857,0x64df6f0,0x7c7014]
    if a == 0x41ca900:
        print(hex(a),registered.get(a), "indirect callback", hex(cb), hex(rela[cb]), "excluded")
        assert raw[23:26] == b"\x48\x8b\x05" and rela[cb] == 0x1688720
        continue
    score = compare(raw, adapter)
    for probe in probes:
        assert compare(raw, probe) == score
    print(hex(a), registered.get(a,"open"), "mapped", int(a in mapped), "raw", score, "/120 callback", hex(cb), len(body(cb)), registered.get(cb,"open"))

# Resolve instruction-boundary address uses and the first consuming call.
assert len(family) == 22
print("wrapper object",hashlib.sha256(adapter.data()).hexdigest(),"relocations",list(links))
sites = {}
for m in re.finditer(rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", text.data()):
    pc = text["sh_addr"] + m.start()
    target = pc + 7 + struct.unpack_from("<i", node, pc-bias+3)[0]
    if target in family:
        owner = starts[bisect.bisect_right(starts, pc)-1]
        sites.setdefault(owner, {})[pc] = target
assert len(sites) == 13 and sum(map(len,sites.values())) == 72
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
assert candidates <= family.keys()
if snapshot:
    assert candidates == set(family) - registered.keys()
    print("checking base registry overlaps")
    registry = json.loads(Path("research/byte-windows.json").read_bytes())
    for source in [None] + registry["shards"]:
        rows = registry["windows"] if source is None else json.loads(Path(source).read_bytes())["windows"]
        for row in rows:
            if row.get("target") == "node115" and row["start"] < max(family)+120 and row["end"] > min(family):
                assert not any(row["start"] < a+120 and row["end"] > a for a in candidates), row["id"]
for owner, uses in sites.items():
    code = decode(owner)
    indexes = {i.address: n for n,i in enumerate(code)}
    for pc, target in uses.items():
        n = indexes[pc]
        i = code[n]
        assert i.mnemonic == "lea" and i.address+i.size+i.disp == target
        end = next(j for j in range(n+1,len(code)) if code[j].mnemonic == "call")
        call = code[end]
        window = code[n+1:end]
        if target not in candidates:
            continue
        assert not any(u.group(capstone.CS_GRP_JUMP) for u in window)
        sink = rela[call.address+call.size+call.disp]
        assert sink in (0x141e3a0, 0x5c9b830)
        template, args = window[-2:]
        if template.op_str.startswith("rdi, [rsp"):
            template = window[-3]
        assert template.mnemonic == "lea" and "rip" in template.op_str
        assert template.op_str.startswith("rdi," if sink == 0x5c9b830 else "rsi,")
        ptr = template.address+template.size+template.disp
        if args.op_str == "rdx, r12":
            definition = next(u for u in reversed(code[:end]) if u.op_str.startswith("r12,"))
            assert (definition.mnemonic, definition.op_str) == ("lea","r12, [rsp + 0x90]")
            base = 0x90
        else:
            assert args.mnemonic == "lea" and "[rsp +" in args.op_str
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
                assert 0 < tag < 128
                literal = node[ptr:ptr+tag].decode()
                ptr += tag
        store = window[0]
        assert store.mnemonic == "mov" and "[rsp +" in store.op_str
        assert store.operands[1].reg == i.operands[0].reg
        index, rem = divmod(store.disp-base, 16)
        assert rem == 8 and 0 <= index < len(labels)
        label = labels[index]
        assert not any(u.mnemonic == "mov" and u.op_str.startswith("qword ptr [rsp") and u.disp == store.disp for u in window[1:])
        assert label in fields[target], (hex(target),label)
        calls.setdefault(call.address, []).append(f"{pc:x}->{target:x}/{label}")
assert len(calls) == 17 and sum(map(len, calls.values())) == 35
assert {x for group in sites.values() for x in group.values()} == family.keys()
for call, rows in calls.items():
    print(f"sink {call:x}", *rows)

# Retain the instruction scheduling mismatch for the numeric callbacks.
for name, wrapper, number in [("3Ntl",0x41ca200,0x1689420), ("4Ntli",0x41ca880,0x1689590),
                              ("8UsdcNtli",0x41ca600,0x1689590)]:
    outer, = [s for s in probes if name in s.name]
    inner = section(relocations(outer)[26][1])
    a = family[wrapper]
    raw = body(a)
    assert len(raw) == len(inner.data()) == 199
    ri = relocations(inner)
    dest = [i.address+i.size+i.disp for i in decode(a) if "rip" in i.op_str]
    text_at, string_fn, num_slot, fmt1, got1, perp, fmt2, got2, close = dest
    assert node[text_at:text_at+len(name)-1] == name[1:].encode()
    assert string_fn == 0x46dd7f0 and rela[num_slot] == number
    assert got1 == got2 == 0x64df6f0 and node[close] == ord(")")
    assert node[fmt1:fmt1+5] == b"\xc0\x01(\xc0\0" and node[fmt2:fmt2+5] == b"\x02, \xc0\0"
    assert node[rela[perp]:rela[perp]+4] == b"Perp" and struct.unpack_from("<Q",node,perp-8192+8)[0] == 4
    assert list(ri)[3:] == [93,110,124,141,158,169]
    diff = [n for n,(x,y) in enumerate(zip(raw,inner.data())) if x != y and not any(o <= n < o+4 for o in ri)]
    assert diff and max(diff) < 90
    # Diagnose the mismatch without relaxing the byte comparison above.
    # Compare decoded instructions, retaining registers and stack displacements.
    def instructions(code):
        return [(u.mnemonic, u.op_str.split("[rip")[0] if "[rip" in u.op_str else u.op_str)
                for u in code]

    built = instructions(md.disasm(inner.data(), a))
    actual = instructions(decode(a))
    if name == "8UsdcNtli":
        assert actual == built[:7] + built[19:21] + built[7:19] + built[21:]
    else:
        assert actual == built[:6] + built[7:10] + built[6:7] + built[10:]
    # Reconcile object strings and referenced code symbols in operand order.
    operands = [sym for _, sym in ri.values()]
    for index, literal in [(0, name[1:].encode()), (3, node[fmt1:fmt1+5]),
                           (6, node[fmt2:fmt2+5]), (8, b")")]:
        sym = operands[index]
        pos = sym["st_value"]
        assert section(sym).data()[pos:pos+len(literal)] == literal
    assert ("3impy" if number == 0x1689420 else "3impx") in operands[2].name
    assert all("4core3fmt5write" in operands[j].name for j in (4, 7))
    assert compare(body(string_fn),section(operands[1])) >= 15
    assert rela[ref(string_fn,body(string_fn),15)] == 0x167fa70
    pair = section(operands[5])
    assert pair.data()[8:16] == struct.pack("<Q",4)
    string = relocations(pair)[0][1]
    assert section(string).data()[string["st_value"]:][:4] == b"Perp"
    print(name[1:], hex(a), "unmatched outside object relocations",len(diff),"last difference",max(diff))


def check_link(raw):
    compare(raw,adapter)
    assert ref(0x41ca600,raw,26) == 0x46dc8b0, "wrong fee callback"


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
            assert str(error) == "wrong fee callback"
        print("rejected", "redirect to Ntli" if offset == 26 else "flipped error branch")
    else:
        raise AssertionError("accepted corruption")

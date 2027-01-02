"""Static, digest-bound comparison of the #115 shared EVM admission window."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START = 0x41D5D90
END = 0x41D60CC
SHA = "72919df983d7b7fc0957e541a264f61c100d3310ddf9c65d9acc8a88ba04219d"


def require(condition, why):
    if not condition:
        raise ValueError(why)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def vectors():
    data = (HERE.parent / "RE-009-i3910-block-reader-emulation-115/vectors.jsonl").read_bytes()
    require(sha(data) == "ac6a8308af98c97951087dbaf9468cb7eaf44f4f80b1ad7ebca9721101830664",
            "prior interpreter vector digest")
    for line in data.splitlines():
        row = json.loads(line)
        case, expected = row["case"], row["expected"]
        if case["kind"] != "checked_block":
            continue
        if expected["status"] == "err":
            require(expected["error_message"].startswith("EVM block hash mismatch: "), "error")
        print(case["id"], case["payload_hex"], expected["status"], expected.get("header_number", ""),
              expected.get("block_hash_hex", ""), expected.get("tx_count", ""), sep="\t")



import sys

import capstone
import elftools
from elftools.elf.elffile import ELFFile

sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare

# These disjoint witnesses are looked up by registry identity, never by decoding
# the admission window. The two Storage drops are explicitly conditional.
WITNESSES = {
    "assemble": "node115-evm-block-node-176cc20",
    "hash_slow": "node115-w3-thinlto-vendored-crates-1426dc0",
    "ommers_root": "node115-alloy-ommers-432b940",
    "tx_root": "node115-alloy-block-roots-43140f0",
    "withdrawals_root": "node115-i3929-p01awr-1439bc0",
    "initialize": "node115-unmined-w19-43ccd70",
    "panic_in_cleanup": "node115-std-1680cab",
    "drop_body": "node115-rust-core-storage-archive-value-ownership-4231a30",
    "drop_block": "node115-rust-core-storage-archive-value-ownership-4232010",
}

# All inbound FF 15 sites found through the unique relative GOT slot.
CALLERS = {
    0x17BBCF0: (0x17BBDD9,),
    0x1968F20: (0x19693EE, 0x1969B95),
    0x22EB590: (0x22EB847,),
    0x22EB9A0: (0x22EBA13,),
    0x2F3ED50: (0x2F3EE39,),
    0x3B6B4E0: (0x3B6B576,),
    0x4212C50: (0x4212CC3,),
    0x4212D60: (0x421300E,),
    0x4792E90: (0x4792F79,),
    0x5AF82C0: (0x5AF8333,),
}

DIRECT = (("11ommers_root", "ommers_root"), ("7tx_root", "tx_root"),
          ("16withdrawals_root", "withdrawals_root"), ("10initialize", "initialize"),
          ("176drop_in_place$LT$alloy_consensus..block..BlockBody", "drop_body"),
          ("41drop_in_place$LT$checked..SealedBlock", "drop_block"),
          ("_Unwind_Resume", "_Unwind_Resume"))
GOT = (("8assemble", "assemble"), ("6Header9hash_slow", "hash_slow"),
       ("16panic_in_cleanup", "panic_in_cleanup"), ("memcpy", "memcpy"))


def one(seq):
    value, = seq
    return value


def i32(data, pos):
    return struct.unpack_from("<i", data, pos)[0]


def frame(data, pos):
    return data[pos:pos + 4 + i32(data, pos)]


def label(elf, sym):
    return sym.name or elf.get_section(sym["st_shndx"]).name


def rels(elf, section):
    table = elf.get_section_by_name(".rela" + section.name)
    syms = elf.get_section(table["sh_link"])
    for row in table.iter_relocations():
        sym = syms.get_symbol(row["r_info_sym"])
        yield row["r_offset"], row["r_info_type"], row["r_addend"], sym


def extract(path):
    """Capture compiler output, including unwind data, before reading #115."""
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        require(elf["e_machine"] == "EM_X86_64" and elf["e_type"] == "ET_REL", "object ABI")
        funcs = [s for s in elf.get_section_by_name(".symtab").iter_symbols()
                 if s["st_info"]["type"] == "STT_FUNC" and s["st_size"]]

        def function(pattern):
            sym = one(s for s in funcs if pattern in s.name)
            sec = elf.get_section(sym["st_shndx"])
            require(sym["st_value"] == 0 and sym["st_size"] == len(sec.data()), "function size")
            return sec

        text = function("7checked5admit17h")
        records = []
        for off, kind, add, sym in rels(elf, text):
            record = dict(offset=off, type=kind, addend=add, symbol=label(elf, sym))
            if kind == 2:
                literal = elf.get_section(sym["st_shndx"])
                require(literal.name.startswith(".rodata") and sym["st_size"] == 32, "literal")
                at = sym["st_value"]
                record["literal"] = literal.data()[at:at + 32].hex()
            records.append(record)
        eh = elf.get_section_by_name(".eh_frame")
        refs = {off: (label(elf, sym), kind, add) for off, kind, add, sym in rels(elf, eh)}
        f = one(off for off, v in refs.items() if v == (text.name, 2, 0)) - 8
        c = f + 4 - i32(eh.data(), f + 4)
        lsda = elf.get_section_by_name(".gcc_except_table" + text.name[5:])
        require(refs[f + 17] == (lsda.name, 2, 0) and
                refs[c + 19] == ("DW.ref.rust_eh_personality", 2, 0), "unwind relocation")
        helpers = {}
        for name, token in (("drop_block", "41drop_in_place$LT$checked..SealedBlock"),
                            ("initialize", "17OnceCell$LT$T$GT$10initialize17h")):
            sec = function(token)
            helpers[name] = {"body": sec.data().hex(),
                             "offsets": [r[0] for r in rels(elf, sec)]}
        return dict(symbol=text.name[6:], body=text.data().hex(), relocations=records,
                    fde=frame(eh.data(), f).hex(), cie=frame(eh.data(), c).hex(),
                    lsda=lsda.data().hex(), helpers=helpers)


def canonical(obj):
    # Path-dependent rustc crate hashes affect names only. Preserve the originals.
    raw = re.sub(r"17h[0-9a-f]{16}E", "17hE", json.dumps(obj, sort_keys=True))
    return re.sub(r"\.Lanon\.[0-9a-f]{32}\.", ".Lanon.", raw)


class Node:
    def __init__(self, stream):
        data = stream.read()
        require(sha(data) == TARGET, "Linux x86-64 #115 digest")
        elf = ELFFile(stream)
        self.parts = {}
        for name in [".text", ".plt", ".rodata", ".eh_frame_hdr", ".eh_frame",
                     ".gcc_except_table", ".data.rel.ro"]:
            sec = elf.get_section_by_name(name)
            self.parts[name] = sec["sh_addr"], sec.data()
        self.dynamic = {}
        for name in [".rela.dyn", ".rela.plt"]:
            table = elf.get_section_by_name(name)
            syms = elf.get_section(table["sh_link"])
            for address, info, add in struct.iter_unpack("<QQq", table.data()):
                kind = info & 0xffffffff
                if kind == 8:
                    self.dynamic[address] = (kind, add)
                if kind in (6, 7):
                    self.dynamic[address] = (kind, syms.get_symbol(info >> 32).name)
        base, hdr = self.parts[".eh_frame_hdr"]
        require(hdr[:4] == b"\x01\x1b\x03\x3b" and len(hdr) == 12 + i32(hdr, 8) * 8,
                "unwind header format")
        self.index = {base + pc: base + off for pc, off in struct.iter_unpack("<ii", hdr[12:])}
        self.cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.cs.detail = True

    def read(self, section, address, size):
        base, data = self.parts[section]
        start = address - base
        require(0 <= start <= len(data) - size, section)
        return data[start:start + size]

    def fde(self, pc):
        pos = self.index[pc]
        base, eh = self.parts[".eh_frame"]
        f = frame(eh, pos - base)
        require(pos + 8 + i32(f, 8) == pc and i32(f, 12) > 0, "FDE pc")
        return pos, f

    def instructions(self, pc):
        n = i32(self.fde(pc)[1], 12)
        ins = list(self.cs.disasm(self.read(".text", pc, n), pc))
        require(sum(i.size for i in ins) == n, "incomplete disassembly " + hex(pc))
        return ins

    def slot(self, kind, dest):
        return one(addr for addr, v in self.dynamic.items() if v == (kind, dest))

    def unwind_plt(self):
        slot = self.slot(7, "_Unwind_Resume")
        base, plt = self.parts[".plt"]
        return one(base + i for i in range(0, len(plt), 16) if plt[i:i+2] == b"\xff\x25"
                   and base + i + 6 + i32(plt, i + 2) == slot)

    def helper_hits(self, helper):
        # Ignore only ELF relocation fields emitted in this helper. Exclude the
        # admission FDE from the search for alternative specializations.
        body, pat, cursor = bytes.fromhex(helper["body"]), b"", 0
        for off in helper["offsets"]:
            pat += re.escape(body[cursor:off]) + b".{4}"
            cursor = off + 4
        pat += re.escape(body[cursor:])
        base, text = self.parts[".text"]
        return [base + m.start() for m in re.finditer(pat, text, re.S)
                if (base + m.end() <= START or base + m.start() >= END)
                and base + m.start() in self.index
                and i32(self.fde(base + m.start())[1], 12) == len(body)]


def render(ins):
    return "".join(f"{i.address:#010x} {i.bytes.hex():<28} {i.mnemonic} {i.op_str}\n"
                   for i in ins)


def operand(ins):
    return ins.address + ins.size + i32(ins.bytes, ins.size - 4)


def witnesses(node):
    # A bounded set of shards, including the inline Storage ownership entries.
    names = ["alt-state-type-decoders", "dep-rust-core-01", "dep-vendored-alloy-block-roots",
             "dep-vendored-crates-01", "dep-vendored-crates-05", "dep-vendored-crates-06", "fp-evm"]
    files = [ROOT / "research/byte-windows.json"]
    files.extend(ROOT / f"research/byte-windows/{n}.json" for n in names)
    by_id, by_start = {}, {}
    for file in files:
        for item in json.loads(file.read_bytes())["windows"]:
            if item["id"] not in WITNESSES.values() and item["start"] not in CALLERS:
                continue
            a, b = item["start"], item["end"]
            require(item["target"] == "node115" and (b <= START or a >= END), "witness scope")
            require(i32(node.fde(a)[1], 12) == b - a and
                    sha(node.read(".text", a, b-a)) == item["target_body_sha256"], item["id"])
            by_id[item["id"]] = a
            by_start[a] = item
    return {role: by_id[wid] for role, wid in WITNESSES.items()}, by_start


def disjoint_checks(node, helpers, a):
    """Check independent cross-references and keep duplicate counts explicit."""
    roots = [a[k] for k in ("ommers_root", "tx_root", "withdrawals_root")]
    groups = []
    for pc in (0x29A6B90, 0x5601E50, 0x5605EE0):
        calls = [(i.address, operand(i)) for i in node.instructions(pc)
                 if i.mnemonic == "call" and i.bytes[0] == 0xe8]
        sites = [(s, d) for s, d in calls if d in roots + [a["initialize"]]]
        require([d for s, d in sites] == roots + [a["initialize"]] * 2, "companion calls")
        groups.append({"fde_start": hex(pc), "direct_sites": [hex(s) for s, d in sites]})

    tx = {i.address: i for i in node.instructions(a["tx_root"])}
    require(tx[0x4314305].op_str.endswith(", 0x150") and
            operand(tx[0x431431B]) == 0x3ef37d0, "EIP-2718 transaction stride and encoder")
    w = {i.address: i.op_str for i in node.instructions(a["withdrawals_root"])}
    require(w[0x1439DD1] == "rcx, [rbx + rbx*2]" and w[0x1439DD5] == "rcx, 4",
            "withdrawal stride")

    drops = node.helper_hits(helpers["drop_block"])
    initializers = node.helper_hits(helpers["initialize"])
    require(len(drops) == 20 and a["drop_block"] in drops, "drop specialization")
    drop = {i.address: i for i in node.instructions(a["drop_block"])}
    require(all(operand(drop[pc]) == a["drop_body"] for pc in (0x423203b, 0x423204d)),
            "drop pair")
    require(len(initializers) == 7 and a["initialize"] in initializers, "initializer family")
    callbacks = {}
    for init in initializers:
        ins = node.instructions(init)
        table = operand(one(i for i in ins if i.mnemonic == "lea" and "rip" in i.op_str))
        closures = [node.dynamic[table + n][1] for n in (24, 32)]
        if all(any(i.mnemonic == "call" and i.bytes[:2] == b"\xff\x15" and
                   node.dynamic.get(operand(i)) == (8, a["hash_slow"])
                   for i in node.instructions(c)) for c in closures):
            callbacks[hex(init)] = dict(vtable=hex(table), closures=list(map(hex, closures)))
    require(len(callbacks) == 3 and hex(a["initialize"]) in callbacks, "header cache family")

    # Recover the human-readable error through the indexed Display dispatch.
    display = {i.address: i for i in node.instructions(0x46EF710)}
    table = operand(display[0x46EF717])
    arm = table + i32(node.read(".rodata", table + 357 * 4, 4), 0)
    msg = operand(display[arm + 11])
    require(arm == 0x46F12B7 and msg == 0x7DDEB9 and
            display[arm + 18].op_str == "edx, 0x17" and
            node.read(".rodata", msg, 23) == b"EVM block hash mismatch", "error Display")
    return dict(companion_groups=groups, drop_candidates=list(map(hex, drops)),
                initializer_candidates=list(map(hex, initializers)), header_hash_callbacks=callbacks,
                error_display=dict(table=hex(table), arm=hex(arm), message=hex(msg)))


def destinations(node, records, a):
    """Resolve symbol roles and dynamic addresses without the admission text."""
    out = []
    ro, data = node.parts[".rodata"]
    for rec in records:
        off, kind, name = rec["offset"], rec["type"], rec["symbol"]
        if kind == 2:
            role = "EMPTY_ROOT_HASH"
            lit = bytes.fromhex(rec["literal"])
            require(len(lit) == 32 and data.count(lit) == 1, "unique .rodata value")
            addr = ro + data.index(lit)
        elif kind == 4:
            role = one(r for key, r in DIRECT if key in name)
            addr = node.unwind_plt() if role == "_Unwind_Resume" else a[role]
        elif kind == 9:
            role = one(r for key, r in GOT if key in name)
            addr = node.slot(6, "memcpy") if role == "memcpy" else node.slot(8, a[role])
        else:
            raise ValueError("relocation type")
        require(rec["addend"] == (12 if off == 0x14a else -4), "addend")
        out.append(dict(**rec, role=role, base=addr, target_operand=addr+rec["addend"]+4,
                        witness=WITNESSES.get(role, role),
                        conditional=role in ("drop_block", "drop_body")))
    require(len(out) == 16 and sum(r["conditional"] for r in out) == 3, "binding count")
    return out


def place(source, rows, va=START):
    """ELF x86-64 field S+A-P (GOT slot or PLT stub where required)."""
    result, last = bytearray(source), 0
    for r in rows:
        p = r["offset"]
        require(last <= p <= len(result) - 4 and result[p:p+4] == bytes(4),
                "invalid relocation field")
        struct.pack_into("<i", result, p, r["base"] + r["addend"] - (va + p))
        last = p + 4
    return bytes(result)


def unwind(node, obj, a):
    # Check every non-address byte and restore the linker-assigned pointers.
    address, target_fde = node.fde(START)
    require(address == 0x12967D8 and i32(target_fde, 12) == END-START, "FDE")
    cie_address = address + 4 - i32(target_fde, 4)
    lsda_address = address + 17 + i32(target_fde, 17)
    require((cie_address, lsda_address) == (0x103D604, 0x331FE0), "CIE or LSDA")
    other, peer = node.fde(a["assemble"])
    require(other+4-i32(peer, 4) == cie_address, "shared unwind CIE")
    base, eh = node.parts[".eh_frame"]
    target_cie = frame(eh, cie_address - base)
    personality = cie_address + 19 + i32(target_cie, 19)
    require(node.dynamic[personality] == (8, 0x5cad7b0), "personality slot")
    f, c, ls = (bytearray.fromhex(obj[key]) for key in ("fde", "cie", "lsda"))
    struct.pack_into("<ii", f, 4, address+4-cie_address, START-(address+8))
    struct.pack_into("<i", f, 17, lsda_address-(address+17))
    struct.pack_into("<i", c, 19, personality-(cie_address+19))
    require(f == target_fde and c == target_cie, "CFI mismatch")
    require(len(ls) == 56 and ls == node.read(".gcc_except_table", lsda_address, 56), "LSDA")
    return dict(fde=hex(address), cie=hex(cie_address), lsda=hex(lsda_address),
                fde_bytes=f.hex(), cie_bytes=c.hex(), lsda_bytes=ls.hex(),
                personality_slot=hex(personality))


def incoming(node, windows):
    slot = node.slot(8, START)
    base, text = node.parts[".text"]
    hits = []
    for m in re.finditer(b"[\xe8\xe9]|\xff[\x15\x25]", text):
        p = m.end()
        if p + 4 > len(text):
            continue
        dest = base + p + 4 + i32(text, p)
        if len(m[0]) == 1 and dest == START or len(m[0]) == 2 and dest == slot:
            hits.append((base + m.start(), m[0]))
    require(hits == [(s, b"\xff\x15") for sites in CALLERS.values() for s in sites],
            "inbound direct/indirect candidate sites")
    rows, context = [], ""
    for pc, sites in CALLERS.items():
        ins = node.instructions(pc)
        win = windows.get(pc, {})
        owner = win.get("component", "unassigned")
        for site in sites:
            j = one(n for n, i in enumerate(ins) if i.address == site)
            require(ins[j].mnemonic == "call" and operand(ins[j]) == slot, "inbound instruction")
            rows.append(dict(start=hex(pc), end=hex(ins[-1].address + ins[-1].size),
                             site=hex(site), component=owner, dependency=win.get("dependency"),
                             id=win.get("id")))
            context += f"\n{pc:#x} {owner} {win.get('id', '')}\n" + render(ins[j-2:j+11])
    require(sum(r["component"] == "storage" for r in rows) == 2, "archive calls")
    return dict(slot=hex(slot), sites=rows), context


def controls(source, target, rows, variants):
    """Separately reject non-relocation damage and wrong placement."""
    masks = {i for r in rows for i in range(r["offset"], r["offset"]+4)}
    for i in set(range(len(source))) - masks:
        damaged = bytearray(source)
        damaged[i] ^= 1
        require(not compare(damaged, target, rows)["relocation_qualified"], "missed code damage")
    for k, row in enumerate(rows):
        wrong = rows.copy()
        wrong[k] = dict(row, base=row["base"]+1)
        require(place(source, wrong) != target, "missed destination")
    require(place(source, rows, START+1) != target, "VA+1")
    for damaged in (source[:-1], source[1:] + b"\0", b"\0" + source[:-1]):
        if len(damaged) != len(source):
            try:
                compare(damaged, target, rows)
            except ValueError:
                continue
            raise ValueError("truncation accepted")
        require(not compare(damaged, target, rows)["relocation_qualified"], "shift accepted")
    results = {}
    for key, expected in (("wrong_tag", [0x1f9]), ("short", [0x280, 0x281])):
        candidate = bytes.fromhex(variants[key])
        diff = compare(candidate, target, rows)
        require(diff["non_relocation_difference_offsets"] == expected, "source control " + key)
        results[key] = dict(sha256=sha(candidate), differences=expected)
    return dict(non_relocation_bit_flips=len(source)-len(masks), wrong_destinations=len(rows),
                VA_plus_one=1, shifts=2, truncations=1, source_controls=results)


def verify(node, obj):
    source = bytes.fromhex(obj["body"])
    a, windows = witnesses(node)
    support = disjoint_checks(node, obj["helpers"], a)
    rows = destinations(node, obj["relocations"], a)
    remain = [r for r in rows if r["conditional"]]
    placed = place(source, [r for r in rows if not r["conditional"]])
    candidate = place(source, rows)
    # Only now compare admission text and resolve the actual operands.
    target = node.read(".text", START, END-START)
    require(sha(target) == SHA and candidate == target, "conditional placement mismatch")
    ins = node.instructions(START)
    require(len(ins) == 153, "instruction count")
    refs = {}
    for i in ins:
        if i.bytes[0] == 0xe8 and i.mnemonic == "call":
            refs[i.address + i.imm_offset - START] = operand(i)
        elif any(o.type == capstone.CS_OP_MEM and o.mem.base == capstone.x86.X86_REG_RIP
                 for o in i.operands):
            refs[i.address + i.disp_offset - START] = operand(i)
    require(refs == {r["offset"]: r["target_operand"] for r in rows}, "instruction operands")
    require([(i.address, i.op_str) for i in ins if i.mnemonic == "call" and
             i.bytes[0] == 0xff and i.bytes[1] != 0x15] ==
            [(0x41D5FBA, "qword ptr [rax + 0x20]")], "Bytes vtable dispatch")
    raw = compare(source, target, rows)
    bound = compare(placed, target, remain)
    require(raw["relocation_qualified"] and bound["relocation_qualified"], "unexplained bytes")
    inbound, context = incoming(node, windows)
    record = dict(start=START, end=END, source_offset=0, source_body_sha256=sha(placed),
                  target_body_sha256=sha(target), relocations=remain, raw=raw,
                  raw_source_sha256=sha(source), placed=bound, operands=rows,
                  conditional_body_sha256=sha(candidate), conditional_differences=0,
                  unwind=unwind(node, obj, a), inbound=inbound, support=support,
                  controls=controls(source, target, rows, obj["variants"]))
    evidence = dict(target_sha256=TARGET, records=[record])
    base = HERE.relative_to(ROOT).as_posix()
    window = dict(id="node115-evm-archive-checked-41d5d90", component="evm", target="node115",
                  start=START, end=END,
                  label="EVM sealed block admission shared by Storage archive decoder "
                        "0x1968f20 and EVM MessagePack/JSON readers (0x41d5d90)",
                  source_kind="first-party clean-room rebuild",
                  target_body_sha256=sha(target),
                  boundary_basis="Complete .eh_frame FDE, 153 instructions and independent Rust "
                                 "FUNC. Placed 13/16 ELF relocations, leaving three drop operands.",
                  evidence=base+"/records.json",
                  source=dict(path=base+"/placed.hex", encoding="hex", offset=0,
                              length=len(placed), body_sha256=sha(placed)),
                  relocations=dict(path=base+"/records.json", pointer=["records", 0, "relocations"]))
    shard = dict(schema_version=1, windows=[window])
    print("target", TARGET, "0x41d5d90..0x41d60cc", len(ins), "instructions")
    print("object", sha(source), raw["raw_equal_bytes"], "raw equal of", len(source),
          raw["non_relocation_bytes"], "non-relocation bytes")
    print("placed", sha(placed), bound["raw_equal_bytes"], "raw equal of", len(placed),
          bound["relocation_bytes"], "bytes masked")
    print("conditional", sha(candidate), "all 828 bytes equal assuming the Storage drop pair")
    print("unwind", "FDE 52B CIE 32B address-adjusted, LSDA 56B exact")
    print("caller sites", len(inbound["sites"]), "control counts", record["controls"])
    return {HERE/"records.json": dump(evidence), HERE/"placed.hex": placed.hex()+"\n",
            HERE/"disassembly.log": render(ins) + context,
            HERE / "storage-archive-checked.json": dump(shard)}


def dump(obj):
    return json.dumps(obj, indent=2, sort_keys=True) + "\n"


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--build", type=Path, help="compare freshly built .o files")
    parser.add_argument("--record", action="store_true", help="regenerate packet from --build")
    parser.add_argument("--vectors", action="store_true")
    args = parser.parse_args()
    if args.vectors:
        vectors()
        return
    print("Python", sys.version.split()[0], "capstone", capstone.__version__,
          "pyelftools", elftools.__version__)
    objfile = HERE/"object.json"
    if args.build:
        obj = extract(args.build/"admit.o")
        obj["variants"] = {}
        for key in ("wrong_tag", "short"):
            variant = extract(args.build/(key+".o"))
            require(canonical(variant["relocations"]) == canonical(obj["relocations"]),
                    "control relocation metadata")
            obj["variants"][key] = variant["body"]
        if not args.record:
            require(canonical(json.loads(objfile.read_bytes())) == canonical(obj), "rebuild drift")
    else:
        require(not args.record, "--record needs --build")
    if not args.record:
        obj = json.loads(objfile.read_bytes())
    with (ROOT/"artifacts/node/115/hl-node").open("rb") as stream:
        outputs = verify(Node(stream), obj)
    outputs[objfile] = dump(obj)
    for path, data in outputs.items():
        if args.record:
            path.write_text(data)
        else:
            require(path.read_bytes() == data.encode(), "record changed " + str(path))
    print("PASS", "fresh rebuild" if args.build else "static replay")


if __name__ == "__main__":
    main()

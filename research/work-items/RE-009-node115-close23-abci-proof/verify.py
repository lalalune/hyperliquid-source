"""RE-009 static comparison. Never write either image or run the target."""
import hashlib
import json
from io import BytesIO
from pathlib import Path
import struct
import subprocess
import sys

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

PACKETS = Path("research/work-items")
OLD = PACKETS / "RE-009-node115-abci-maintenance-identity"
sys.path.insert(0, str(OLD.resolve()))
from collector import build_filter, PATTERN

OUT = Path("work/c23").resolve()
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def sha(b):
    return hashlib.sha256(b).hexdigest()


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def only(items):
    item, = items
    return item


def section(name):
    return elf.get_section_by_name(name)


def data(name):
    return section(name).data()


def base(name):
    return section(name)["sh_addr"]


def within(name, address):
    return base(name) <= address < base(name) + section(name)["sh_size"]


def locate(blob, name, needle):
    check(blob.count(needle) == 1, "ambiguous or absent " + name)
    return base(name) + blob.index(needle)


def fde(addr):
    # hdr encodings 1b/03/3b and pcrel sdata4 in both observed CIEs.
    p = table[addr]
    offset = p - base(".eh_frame")
    length, back, delta, size = struct.unpack_from("<IIiI", frames, offset)
    cie = offset + 4 - back
    check(frames[cie+4:cie+17] == bytes.fromhex("00000000017a5200017810011b")
          or (frames[cie+4:cie+15] == b"\0\0\0\0\x01zPLR\0\x01"
              and frames[cie+24] == 0x1b), "CIE")
    check(16 <= length + 4 <= len(frames)-offset and p+8+delta == addr, "FDE")
    i = addr - base(".text")
    check(0 <= i < i+size <= len(code), "text range")
    return code[i:i+size]


def disasm(addr, body):
    ins = list(md.disasm(body, addr))
    check(sum(i.size for i in ins) == len(body), "decode")
    starts = {i.address for i in ins}
    jumps = [i for i in ins if i.group(cs.CS_GRP_JUMP)]
    indirect = [i for i in jumps if i.operands[0].type != cs.x86.X86_OP_IMM]
    if indirect:
        tail = only(indirect)
        check(tail.bytes[:2] == b"\xff\x25" and
              tail.address+tail.size+tail.disp == got_for(helpers["_rjem_sdallocx"], relative),
              "tail deallocation")
        jumps.remove(tail)
        print("tail deallocation", hex(tail.address))
    check(all(i.operands[0].type == cs.x86.X86_OP_IMM and
              i.operands[0].imm in starts for i in jumps), "local CFG")
    return ins, len(jumps)


def registered(key):
    row = registry["node115-" + key]
    a = row["start"]
    body = fde(a)
    check(row["relocation_qualified"] and len(body) == row["bytes"]
          and sha(body) == row["target_body_sha256"], key)
    print("helper", key, hex(a), len(body), sha(body))
    return a


def got_for(dest, rels):
    return only(p for p, v in rels.items() if v == dest and within(".got", p))


def peer_warn():
    peer = json.loads((OLD / "compiled.json").read_text())["records"][0]
    addr = peer["start"]
    b = fde(addr)
    check(sha(b) == peer["target_body_sha256"], "dispatcher")
    slots = []
    for link in peer["links"]:
        if link["source_symbol"].endswith("6bridge4warn"):
            pos = link["offset"]
            check(b[pos-2:pos] == b"\xff\x15", "peer call")
            slots.append(addr+pos+4+struct.unpack_from("<i", b, pos)[0])
    check(len(slots) == 2 and slots[0] == slots[1], "peer warning agreement")
    dest = relative[slots[0]]
    print("dispatcher warning", hex(addr), hex(slots[0]), hex(dest), sha(fde(dest)))
    return dest


def unwind():
    rel = section(".rela.plt")
    syms = elf.get_section(rel["sh_link"])
    slot = only(r["r_offset"] for r in rel.iter_relocations()
                if r["r_info_type"] == 7 and
                syms.get_symbol(r["r_info_sym"]).name == "_Unwind_Resume")
    plt = data(".plt")
    return only(base(".plt")+i for i in range(16, len(plt), 16)
                if plt[i:i+2] == b"\xff\x25" and
                base(".plt")+i+6+struct.unpack_from("<i", plt, i+2)[0] == slot)


def site_address():
    packet = PACKETS / "RE-009-node115-abci-closure/records.json"
    row = only(r for r in json.loads(packet.read_text())["abci_src_fdes"]
               if r["role"] == "engine_straggler_evm_checkpoint_filter")
    path = row["file"].encode()
    filename = locate(ro, ".rodata", path+b"\0")
    _, line, col = only(row["locations"]).split(":")
    expected = struct.pack("<QII", len(path), int(line), int(col))
    return only(p for p, v in relative.items() if v == filename
                and within(".data.rel.ro", p)
                and relro[p-relbase+8:p-relbase+24] == expected)


def resolve(obj, sym):
    name = sym.name
    if name.startswith("anon."):
        pos, n = sym["st_value"], sym["st_size"]
        literal = obj.get_section(sym["st_shndx"]).data()[pos:pos+n]
        if n == 24:
            # track_caller has a different source path/line in the model.
            check(struct.unpack("<QQII", literal) == (0, 73, 33, 13), "model site")
            return site_address()
        return locate(ro, ".rodata", literal)
    if name == "_Unwind_Resume":
        return unwind()
    token = only(t for t in helpers if t in name)
    return helpers[token]


def direct_calls(addr):
    ins, _ = disasm(addr, fde(addr))
    return [i.operands[0].imm for i in ins if i.mnemonic == "call"
            and i.operands[0].type == cs.x86.X86_OP_IMM]


def object_parts(obj, symbol):
    tab = obj.get_section_by_name(".symtab")
    idx = symbol["st_shndx"]
    body = obj.get_section(idx).data()
    check(symbol["st_info"]["type"] == "STT_FUNC" and symbol["st_value"] == 0
          and len(body) == symbol["st_size"], "whole symbol")
    rs = only(s for s in obj.iter_sections() if s["sh_type"] == "SHT_RELA"
              and s["sh_info"] == idx)
    fields = []
    for r in rs.iter_relocations():
        sym = tab.get_symbol(r["r_info_sym"])
        fields.append((r["r_offset"], r["r_info_type"], r["r_addend"], sym))
    return body, fields


def compare(addr, body, native, fields, verbose=True):
    check(len(body) == len(native), "extent")
    cursor = 0
    for pos, kind, add, name, dest in fields:
        check(kind in (2, 4, 9) and add == -4 and cursor <= pos <= len(body)-4,
              "RELA shape")
        check(body[cursor:pos] == native[cursor:pos], "non-field mismatch")
        expected = struct.pack("<i", dest+add-(addr+pos))
        check(native[pos:pos+4] == expected, "field mismatch")
        if verbose:
            print(pos, kind, add, name.split(".llvm.")[0], hex(dest), expected.hex())
        cursor = pos+4
    check(body[cursor:] == native[cursor:], "non-field mismatch")


def reject(label, fn, reason):
    try:
        fn()
    except ValueError as e:
        check(str(e) == reason, "unexpected rejection")
        print("rejected", label, reason)
        return
    raise ValueError("accepted " + label)


def audit(obj, symbol, addr, expected_hash, count):
    body, records = object_parts(obj, symbol)
    check(sha(body) == expected_hash and len(records) == count, "object drift")
    print("STT_FUNC", symbol.name.split(".llvm.")[0], hex(addr), hex(table[addr]))
    print("object", body.hex())
    fields = []
    for pos, kind, add, sym in records:
        value = resolve(obj, sym)
        if kind == 9:
            value = got_for(value, relative)
        fields.append((pos, kind, add, sym.name, value))
    native = fde(addr)
    ins, jumps = disasm(addr, native)
    for pos, kind, *_ in fields:
        i = only(i for i in ins if i.address <= addr+pos < i.address+i.size)
        off = i.imm_offset if kind == 4 else i.disp_offset
        check(i.address+off == addr+pos and i.address+i.size == addr+pos+4,
              "instruction boundary")
    compare(addr, body, native, fields)
    raw = sum(a == b for a, b in zip(body, native))
    print("target", sha(native), "instructions", len(ins), "local jumps", jumps,
          "raw", raw, "nonfield", len(body)-4*count, "placed", len(body))
    if count == 19:
        wrong_drop = [(*r[:4], alternate if "6Filter" in r[3] else r[4]) for r in fields]
        reject("same-code iterator at " + hex(alternate),
               lambda: compare(addr, body, native, wrong_drop, False), "field mismatch")
        corrupt = bytearray(native)
        corrupt[fields[0][0]] ^= 1
        reject("changed formatter displacement",
               lambda: compare(addr, body, corrupt, fields, False), "field mismatch")
        corrupt = bytearray(native)
        corrupt[0] ^= 1
        reject("changed prologue",
               lambda: compare(addr, body, corrupt, fields, False), "non-field mismatch")
        wrong = [(*r[:4], helpers["6Quoted"] if "9Arguments" in r[3] else r[4])
                 for r in fields]
        reject("directory adapter substituted for message",
               lambda: compare(addr, body, native, wrong, False), "field mismatch")
    return records


binary = Path("artifacts/node/115/hl-node").read_bytes()
check(sha(binary) == DIGEST, "target")
print("node115", DIGEST, "capstone", cs.__version__, "pyelftools", elftools.__version__)
elf = ELFFile(BytesIO(binary))
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
code, ro, relro = map(data, (".text", ".rodata", ".data.rel.ro"))
relbase = base(".data.rel.ro")
frames, hdr = data(".eh_frame"), data(".eh_frame_hdr")
check(hdr[:4] == bytes.fromhex("011b033b"), "header")
h = base(".eh_frame_hdr")
table = {h+a: h+b for a, b in struct.iter_unpack("<ii", hdr[12:])}
relative = {p: v for p, t, v in struct.iter_unpack("<QQq", data(".rela.dyn")) if t == 8}
registry = {r["id"]: r for r in json.loads(
    Path("research/catalogue/byte-coverage.json").read_text())["windows"]}
helpers = {
    "3fmtReNtB6_7Display3fmt": registered("sysroot-storage-restore-1699c10"),
    "9Arguments": registered("fp-abci-evm-checkpoint-message-41ca900"),
    "6Quoted": registered("fp-abci-evm-checkpoint-directory-41ca800"),
    "11InPlaceDrop": registered("abci-evm-checkpoint-drop-prefix-3d54b40"),
    "6Filter": registered("coll-w12-3d65110"),
    "_rjem_sdallocx": registered("native-w3-tls-0320"),
    "format12format_inner": registered("thinlto-141e3a0"),
    "6report7is_file": registered("fp-storage-checkpoint-1500d20"),
    "6report4warn": peer_warn(),
}
caller = 0x38c56f0
instructions, _ = disasm(caller, fde(caller))
edge = only(i for i in instructions if i.address == 0x38c615e)
check(edge.mnemonic == "call" and edge.operands[0].type == cs.x86.X86_OP_IMM, "caller")
entry = edge.operands[0].imm
check(entry == 0x3d5dca0, "collector")
print("prune", hex(caller), hex(edge.address), "->", hex(entry))

print(subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip())
subprocess.run(["cargo", "+1.95.0", "build", "--lib", "--locked", "--offline",
                "--release", "-j2", "--manifest-path", OLD / "probe/Cargo.toml",
                "--target-dir", OUT], check=True)
check((OUT / "release/deps").is_dir(), "dependency build")
build_filter(OUT)
single = ELFFile(BytesIO((OUT / "single/checkpoint_probe.o").read_bytes()))
negative = only(s for s in single.get_section_by_name(".symtab").iter_symbols()
                if "18from_iter_in_place" in s.name and s["st_size"])
short, short_fields = object_parts(single, negative)
check(len(short) == 781 and len(short_fields) == 19 and sha(short) ==
      "1267310a5b63c25a31c31959782af556f2aec5e20a56ba9da3bfdadf83cdb579",
      "single CGU negative")
print("rejected single CGU", len(short), sha(short))
objects = [ELFFile(BytesIO(f.read_bytes())) for f in (OUT / "split").glob(PATTERN)]
obj, main = only((o, s) for o in objects
                 for s in o.get_section_by_name(".symtab").iter_symbols()
                 if "18from_iter_in_place" in s.name and s["st_size"])
prior = json.loads((OLD / "collector.json").read_text())["records"][0]
# Search for the drop bodies without consulting the collector's operands.
for _, _, _, ref in object_parts(obj, main)[1]:
    if "11InPlaceDrop" not in ref.name and "6Filter" not in ref.name:
        continue
    buf, rs = object_parts(obj, ref)
    prefix = buf[:rs[0][0]]
    matches = []
    hits = 0
    offset = code.find(prefix)
    while offset >= 0:
        va = base(".text") + offset
        if va in table and len(fde(va)) == len(buf):
            hits += 1
            predicted = [(p, k, a, sym.name, got_for(helpers[sym.name], relative))
                         for p, k, a, sym in rs]
            try:
                compare(va, buf, fde(va), predicted, False)
            except ValueError as err:
                check(str(err) in ("field mismatch", "non-field mismatch"), "search")
            else:
                matches.append(va)
        offset = code.find(prefix, offset+1)
    print("cleanup search", len(buf), "prefix+extent", hits, "placed", len(matches))
    if "6Filter" in ref.name:
        paths = registered("storage-checkpoint-paths-3d5dab0")
        restore = registered("fp-storage-exact-3915d30")
        check(paths in direct_calls(0x38c51f0), "storage consumer")
        path_calls, restore_calls = direct_calls(paths), direct_calls(restore)
        check(len(matches) == 22, "iterator candidates")
        winner = only(a for a in matches if path_calls.count(a) == 2
                      and restore_calls.count(a) == 1)
        print("two path calls + one restore call", hex(winner))
        alternate = next(a for a in matches if a != winner)
        check(alternate not in path_calls and alternate not in restore_calls, "alternate")
    else:
        winner = only(matches)
    check(resolve(obj, ref) == winner, "registered cleanup")
    helpers["6Filter" if "6Filter" in ref.name else "11InPlaceDrop"] = winner
records = audit(obj, main, entry, prior["source_body_sha256"], 19)
old = PACKETS / "RE-009-node115-abci-evm-filter-identity/compiled.json"
drops = {r["role"]: r for r in json.loads(old.read_text())["records"]}
for token, role in [("11InPlaceDrop", "drop_prefix"), ("6Filter", "drop_tail")]:
    symbol = only(s for _, _, _, s in records if token in s.name)
    row = drops[role]
    audit(obj, symbol, helpers[token], row["source_body_sha256"], len(row["relocations"]))

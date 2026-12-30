"""Static RE-005 comparison of the ValidatorL1Vote serializers and D cleanup."""
import argparse
import json
import runpy
import struct
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ARM = runpy.run_path("research/work-items/RE-005-i3912-tagged-order-arms/census.py")
Image, SHA, digest, pc = (ARM[k] for k in ("Image", "SHA", "digest", "pc"))


def profile(owned):
    global VA, SIZE, COUNT, SITE, FDE_LEN, FIRST, LAST, LEA, TABLE, ADVANCES, OWNED
    OWNED = owned
    if owned:
        VA, SIZE, COUNT, SITE, FDE_LEN = 0x50d0cc0, 5067, 117, 0x4d8879a, 452
        FIRST, LAST, LEA = 1260, 4828, 108
        TABLE = [76, 921, 505, 709, 293, 1133, 1164]
        ADVANCES = [(172, 96, 87), (387, 80, 71)]
    else:
        VA, SIZE, COUNT, SITE, FDE_LEN = 0x50cd9b0, 5190, 118, 0x4d85e1a, 464
        FIRST, LAST, LEA = 1267, 4951, 121
        TABLE = [76, 930, 516, 719, 305, 1141, 1172]
        ADVANCES = [(177, 95, 86), (400, 80, 71)]


def extract(folder):
    release = folder / "x86_64-unknown-linux-gnu/release"
    im = Image(release / "shared")
    symbol, = [s for s in im.elf.get_section_by_name(".symtab").iter_symbols()
               if "ValidatorL1VoteAction$GT$9serialize" in s.name and s["st_size"] == SIZE]
    name = ".text." + symbol.name
    path, = [p for p in release.glob("deps/shared-*.shared.*.rcgu.o")
             if (name + "\0").encode() in p.read_bytes()]
    with path.open("rb") as fp:
        obj = ELFFile(fp)
        raw = obj.get_section_by_name(name).data()
        tab = obj.get_section_by_name(".rela" + name)
        syms = obj.get_section(tab["sh_link"])
        rows = {}
        for r in tab.iter_relocations():
            label = syms.get_symbol(r["r_info_sym"])
            assert r["r_addend"] == -4 and r["r_info_type"] in (2, 4, 9)
            offset = r["r_offset"]
            assert offset not in rows
            rows[offset] = [r["r_info_type"], label.name or obj.get_section(label["st_shndx"]).name]
    start = symbol["st_value"]
    linked = im.body(start)
    assert len(raw) == len(linked) == SIZE
    mask = {j for k in rows for j in range(k, k+4)}
    assert len(mask) == 4 * len(rows)
    assert all(raw[i] == v or i in mask for i, v in enumerate(linked))
    return im, start, symbol.name, raw, rows


def instructions(body):
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    seq = list(md.disasm(body, 0))
    assert sum(i.size for i in seq) == len(body)
    return seq


def landing_pads(im, start):
    raw = im.read(im.frames[start]["lsda"], 2048)
    assert raw[:5].hex() == "ff9be80201"
    index = 5

    def uleb():
        nonlocal index
        value = shift = 0
        while True:
            b = raw[index]
            index += 1
            value |= (b & 127) << shift
            if b < 128:
                return value
            shift += 7
            assert shift < 64

    n = uleb()
    end = index + n
    result = []
    while index < end:
        pos, length, pad, action = (uleb() for _ in range(4))
        result.append([pos, pos+length, pad, action])
    assert index == end
    assert end == 359
    return raw[:364], result


def table(im, start):
    base = pc(im.body(start), start, 63)
    return [base + d - start for d in struct.unpack("<7i", im.read(base, 28))]


def target_offset(i):
    # Two distinct, shorter branches in the build. Only for CFG and LSDA comparisons.
    return i + 9*(i >= FIRST+9) + 9*(i >= LAST+9)


def check_code(t, c, rows):
    left, right = instructions(t), instructions(c)
    assert len(right) == (988 if OWNED else 1017) and len(left) == len(right)+4
    assert len(t) == SIZE+18 and len(c) == SIZE
    if OWNED:
        assert t[108:129].hex() == "4d8d6c24fc4c89ac24a80000004c89ac24b0000000"
        assert c[108:129].hex() == "498d4424fc48898424a800000048898424b0000000"
    else:
        assert t[121:141].hex() == "4d8d7dfc4c89bc24a80000004c89bc24b0000000"
        assert c[121:141].hex() == "498d45fc48898424a800000048898424b0000000"
    for x, y, join in [(FIRST, FIRST, 4380 if OWNED else 4366), (LAST+9, LAST, SIZE-2)]:
        assert t[x:x+5].hex() == ("4c39ee0f84" if OWNED else "4c39fe0f84") and t[x+9:x+14].hex() == "4885f60f84"
        assert c[y:y+5].hex() == "4885f60f8e"
        assert pc(t, 0, x+5) == pc(t, 0, x+14) == target_offset(pc(c, 0, y+5)) == join
    seen, jumps = set(), []
    by_offset = {ins.address: ins for ins in left}
    for ins in right:
        a = ins.address
        if LEA <= a < LEA+20 or FIRST <= a < FIRST+9 or LAST <= a < LAST+9:
            continue
        other = by_offset[target_offset(a)]
        assert ins.size == other.size
        if ins.group(CS_GRP_JUMP) and ins.operands[0].type == X86_OP_IMM:
            dest = ins.operands[0].imm
            assert other.operands[0].imm == target_offset(dest) in by_offset
            assert ins.bytes[:ins.imm_offset] == other.bytes[:ins.imm_offset]
            jumps.append([a, dest])
        elif ins.mnemonic == "call" or any(op.mem.base == X86_REG_RIP for op in ins.operands if op.type == X86_OP_MEM):
            k = a+ins.size-4
            assert rows[k][0] == (2 if ins.mnemonic == "lea" else 4 if ins.bytes[0] == 232 else 9)
            assert ins.bytes[:-4] == other.bytes[:-4]
            seen.add(k)
        else:
            assert ins.bytes == other.bytes, (a, ins, other)
    assert seen == rows.keys() and len(seen) == COUNT
    return jumps


def entry_paths(node):
    # Only follow the direct sentinel arm, including its success retest.
    result = {}
    for addr, length, off, count, value, register in (
            (0x530fee0, 222, 31, 0x7a, 0x4a, "2e"),
            (0x530a300, 224, 27, 0x78, 0x48, "26")):
        if OWNED:
            addr = 0x530dca0 if length == 222 else 0x5308f90
        b = node.body(addr)
        assert len(b) == length
        assert b[off-8:off] == (1 << 63).to_bytes(8, "little")
        assert b[off:off+6].hex() == "31c0483b0671"
        assert b[off+7:off+11].hex() == "498b7e28"
        assert b[off+28:off+32].hex() == "4d39" + register + "75"
        assert b[off+33:off+37].hex() == "498b7e28"
        calls = [ins for ins in instructions(b) if ins.mnemonic == "call"]
        assert [ins.address for ins in calls[:2]] == [off+17, value]
        direct = 0x57cf5d0 if OWNED else 0x57cf860
        assert [pc(b, addr, ins.address+1) for ins in calls[:-1]] == [direct]*2 + [0x57cf5d0]*2
        assert calls[-1].bytes[:2].hex() == "ff15"
        assert pc(b, addr, calls[-1].address+2) == 0x64df520
        assert b[count:count+4].hex() == "41894620"
        result[hex(addr)] = b.hex()
    return result


def inspect(node, folder):
    im, start, name, raw, rows = extract(folder)
    t, c = node.body(VA), im.body(start)
    jumps = check_code(t, c, rows)
    assert table(node, VA) == table(im, start) == TABLE
    a, target_entries = landing_pads(node, VA)
    b, compiled_entries = landing_pads(im, start)
    assert len(target_entries) == len(compiled_entries) == 59
    assert a[359:] == b[359:]
    assert target_entries == [[target_offset(i), target_offset(j), target_offset(pad), action]
                              for i, j, pad, action in compiled_entries]
    literals = iter(("D G PerpCoin C TokenName P UnvalidatedCollection Q Address O E Unvalidated "
                     "Unvalidated Address UnvalidatedString User token Address User technicalStaker "
                     "treasuryStaker Address User treasuryEvmAddress evmRebalanceContract").split())
    refs, helpers = [], {}
    for k, (kind, label) in rows.items():
        j = target_offset(k)
        q, s = pc(t, VA, j), pc(c, start, k)
        row = [k, j, kind, label, hex(q), hex(s)]
        if kind == 2:
            if k != 63:
                lit = next(literals)
                assert node.read(q, len(lit)) == im.read(s, len(lit)) == lit.encode()
                row.append(lit)
        else:
            if kind == 9:
                q, s = node.relative[q], im.relative[s]
            if label == "_Unwind_Resume":
                assert q == 0x63f0a50
                assert node.read(q, 2) == im.read(s, 2) == b"\xff\x25"
            else:
                rec = [hex(s), len(node.body(q)), len(im.body(s)), digest(node.body(q)), digest(im.body(s))]
                assert helpers.setdefault(hex(q), rec) == rec
        refs.append(row)
    assert next(literals, None) is None
    assert len(helpers) == (23 if OWNED else 24)
    assert helpers["0x50ba9f0"][1:3] == [253, 20]
    assert node.read(SITE, 1) == b"\xe8"
    assert pc(node.read(SITE, 5), SITE, 1) == VA

    def frame(obj, va):
        f = obj.frames[va]
        raw = obj.read(f["fde"], FDE_LEN)
        assert int.from_bytes(raw[:4], "little") == FDE_LEN-4
        assert pc(raw, f["fde"], 8) == va+4
        assert pc(raw, f["fde"], 17) == f["lsda"]+4
        return raw

    ft, fc = frame(node, VA), frame(im, start)
    delta = [(i, ft[i], fc[i]) for i in range(21, FDE_LEN) if ft[i] != fc[i]]
    assert len(delta) == 2 and all(x-y == 9 and ft[i-1] == fc[i-1] == 2 for i, x, y in delta)
    assert delta == ADVANCES
    return dict(entries=entry_paths(node), target_sha256=SHA, target_frame=node.frames[VA], compiled_frame=im.frames[start],
                symbol=name, target_body_sha256=digest(t), object_sha256=digest(raw),
                linked_sha256=digest(c), target_lsda=a.hex(), compiled_lsda=b.hex(),
                target_fde=ft.hex(), compiled_fde=fc.hex(), jumps=jumps, table=table(node, VA),
                references=refs, helpers=helpers), raw, c


def controls(node, doc, raw, c):
    target = node.body(VA)
    assert doc["target_sha256"] == SHA and doc["target_frame"] == node.frames[VA]
    assert digest(target) == doc["target_body_sha256"]
    assert digest(c) == doc["linked_sha256"] and digest(raw) == doc["object_sha256"]
    assert entry_paths(node) == doc["entries"]
    assert table(node, VA) == doc["table"]
    assert landing_pads(node, VA)[0].hex() == doc["target_lsda"]
    assert node.read(node.frames[VA]["fde"], FDE_LEN).hex() == doc["target_fde"]
    rows = {}
    for ref in doc["references"]:
        k, j, kind, label, q, s, *lit = ref
        assert target_offset(k) == j and hex(pc(target, VA, j)) == q
        assert hex(pc(c, doc["compiled_frame"]["start"], k)) == s
        if lit:
            assert node.read(int(q, 16), len(lit[0])) == lit[0].encode()
        rows[k] = [kind, label]
    assert check_code(target, c, rows) == doc["jumps"]
    for at in (LEA, 134 if OWNED else 146, FIRST+4, LAST+4, SIZE):
        corrupt = bytearray(c)
        if at == len(c):
            corrupt.append(0)
        else:
            corrupt[at] ^= 1
        try:
            check_code(target, bytes(corrupt), rows)
        except AssertionError:
            continue
        raise AssertionError(f"accepted corruption at {at}")
    print(SHA, hex(VA), "unmatched", SIZE+18, "vs", SIZE, "bytes")
    print("object", digest(raw), "linked", digest(c))
    print(COUNT, "RELA fields,", len(doc["jumps"]), "direct branches checked under CFG mapping")
    print("7 dispatch offsets", doc["table"], "59 LSDA rows, 2 CFI advance changes")
    print("rejected sentinel register, map count, both skip branches and extent changes")
    sentinel = 1 << 63
    # Predicate comparison only. No captured instructions executed.
    for word in (0, 1, sentinel-1, sentinel, sentinel+1, 2*sentinel-1):
        node_free = word != sentinel and word != 0
        compiled_free = 0 < word < sentinel
        assert (node_free == compiled_free) == (word <= sentinel)
        print(hex(word), "node dealloc", node_free, "compiled dealloc", compiled_free)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--builds", nargs=2, type=Path)
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    node = Image(Path("artifacts/node/115/hl-node"), SHA)
    for owned in (False, True):
        profile(owned)
        compare_builds(node, args, "owned-" if owned else "")


def compare_builds(node, args, prefix):
    out = HERE / (prefix + "comparison.json")
    object_path = HERE / (prefix + "object.bin")
    linked_path = HERE / (prefix + "linked.bin")
    if args.builds:
        assert args.builds[0].resolve() != args.builds[1].resolve()
        first, second = [inspect(node, folder) for folder in args.builds]
        assert first[1] == second[1]
        fresh = [first[0], second[0]]
        if args.write:
            out.write_text(json.dumps(fresh, indent=1) + "\n", encoding="utf-8")
            object_path.write_bytes(first[1])
            linked_path.write_bytes(first[2]+second[2])
    else:
        assert not args.write
    docs = json.loads(out.read_text(encoding="utf-8"))
    raw = object_path.read_bytes()
    linked = linked_path.read_bytes()
    assert len(linked) == 2*SIZE and len(raw) == SIZE and len(docs) == 2

    def stable(doc):
        # Rebuilding at another path changes LTO hashes and linked addresses.
        operands = [(k, j, kind, q, lit if kind == 2 else label.split("17h")[0])
                    for k, j, kind, label, q, s, *lit in doc["references"]]
        return (doc["object_sha256"], doc["compiled_lsda"], doc["compiled_fde"][42:],
                doc["jumps"], doc["table"], operands)

    if args.builds:
        assert first[1] == raw
        for doc in fresh:
            assert stable(doc) == stable(docs[0])
    assert stable(docs[0]) == stable(docs[1])
    for i, doc in enumerate(docs):
        code = linked[i*SIZE:(i+1)*SIZE]
        mask = {j for k, *_ in doc["references"] for j in range(k, k+4)}
        assert len(mask) == 4*COUNT and all(code[j] == b or j in mask for j, b in enumerate(raw))
        controls(node, doc, raw, code)
    print("linked byte differences between retained builds", sum(x != y for x, y in
                                                                zip(linked[:SIZE], linked[SIZE:], strict=True)))


if __name__ == "__main__":
    main()

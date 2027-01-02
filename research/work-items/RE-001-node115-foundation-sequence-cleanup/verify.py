"""RE-001 #3906. Where does unwinding after SeqDeserializer count overflow go?"""
from collections import Counter, defaultdict
from pathlib import Path
import sys

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-001-node115-foundation-json-time"))
sys.path.insert(0, str(HERE.parent / "RE-001-node115-foundation-visitor-overflow"))
import replay
import verify as overflow
from foundation_lsda_call_site import decode_lsda

census = replay.census
FREE, RESUME, DOUBLE = 0x635de30, 0x63f0a50, 0x1680cab
WAVE = "RE-001-node115-foundation-smallmap-content-wave5"
P06 = "RE-001-node115-p06-l1map-readers"
P02 = "RE-008-node115-vendored-p02-decoders"
MODELS = {
    "": ("alt_state_decode_bin-*.alt_state_decode-*.rcgu.o.rcgu.o", set()),
    WAVE: ("foundation_smallmap_content_w5-*.foundation_smallmap_content_w5.*rcgu.o",
           {0x376b890, 0x37752e0, 0x37777d0}),
    P06: ("p06rows_bin-*.p06rows-*.rcgu.o.rcgu.o", {0x376bb90}),
    P02: ("alt_state_decode_bin-*.alt_state_decode-*.rcgu.o.rcgu.o", {0x377adc0}),
}
EXTRA = set().union(*(v[1] for v in MODELS.values()))
ALLOCATORS = {"sdallocx", "_rjem_sdallocx"}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def destination(t, ins):
    op, = ins.operands
    if op.type == capstone.x86.X86_OP_IMM:
        return op.imm
    if not (op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP):
        raise AssertionError()
    return t.rel[ins.address + ins.size + ins.disp]


def routes(t, code, pad):
    # Follow both sides of each conditional branch, stopping at resume.
    pending = [(pad, (), frozenset())]
    paths = []
    while pending:
        pc, trace, seen = pending.pop()
        if not (pc not in seen and pc in code):
            raise AssertionError()
        ins = code[pc]
        seen = seen | {pc}
        if ins.mnemonic == "call":
            dest = destination(t, ins)
            trace += ((pc, dest),)
            if dest == RESUME:
                paths.append(trace)
                continue
        if ins.mnemonic.startswith("j"):
            pending.append((destination(t, ins), trace, seen))
            if ins.mnemonic == "jmp":
                continue
        if not (ins.mnemonic not in ("ret", "ud2")):
            raise AssertionError()
        pending.append((pc + ins.size, trace, seen))
    return paths


def landing(table, a, end, code, panic):
    info = decode_lsda(table, 0, 0)
    hdr = info["header"]
    if not (hdr["lpstart_encoding"] == 255 and hdr["call_site_encoding"] == 1):
        raise AssertionError()
    last = a
    matches = []
    for r in info["call_sites"]:
        lo = a + r["start_offset"]
        hi = lo + r["byte_length"]
        delta = int(r["landing_pad"], 16)
        if not (last <= lo < hi <= end and (not delta or a+delta in code)):
            raise AssertionError()
        last = hi
        if lo <= panic < hi:
            if not (panic + code[panic].size <= hi and delta and not r["action"]):
                raise AssertionError()
            matches.append((lo, hi, a+delta))
    row, = matches
    return row


def inline_free(t, code, a, pad, cleanup, resume):
    # Decode the coefficient of the saved capacity in the deallocation size.
    ops = [i for pc, i in code.items() if pad <= pc < cleanup]
    jump, save, load, test, skip, ptr, *size, clear = ops
    if not (jump.mnemonic == "jmp" and destination(t, jump) == save.address):
        raise AssertionError()
    if not (save.mnemonic == "mov" and save.op_str == "rbx, rax"):
        raise AssertionError()
    if not (load.mnemonic == ptr.mnemonic == "mov"):
        raise AssertionError()
    cap = load.operands[0].reg
    for i in load, ptr:
        mem = i.operands[1].mem
        if not (mem.base == capstone.x86.X86_REG_RSP and not mem.index):
            raise AssertionError()
    if not (ptr.operands[0].reg == capstone.x86.X86_REG_RDI and ptr.disp == load.disp+8):
        raise AssertionError()
    if not (test.mnemonic == "test" and [o.reg for o in test.operands] == [cap, cap]):
        raise AssertionError()
    if not (skip.mnemonic == "je" and destination(t, skip) == cleanup + code[cleanup].size):
        raise AssertionError()
    restore = code[destination(t, skip)]
    if not (restore.mnemonic == "mov" and restore.op_str == "rdi, rbx"):
        raise AssertionError()
    if not (restore.address+restore.size == resume):
        raise AssertionError()
    if not (clear.mnemonic == "xor" and clear.op_str == "edx, edx"):
        raise AssertionError()
    factor = {cap: 1}
    for i in size:
        dest, src, *imm = i.operands
        if i.mnemonic == "shl":
            factor[dest.reg] <<= src.imm
        elif i.mnemonic == "imul":
            factor[dest.reg] = factor[src.reg]*imm[0].imm
        else:
            if not (i.mnemonic == "lea" and not src.mem.disp):
                raise AssertionError()
            factor[dest.reg] = factor[src.mem.base]+factor[src.mem.index]*src.mem.scale
    stride = factor[capstone.x86.X86_REG_RSI]
    limit = 1048576 // stride
    cmp, = [i for pc, i in code.items() if pc < a+80 and i.mnemonic == "cmp"
            and i.operands[1].type == capstone.x86.X86_OP_IMM and i.operands[1].imm == limit]
    if not (stride * limit <= 1048576 < stride * (limit+1)):
        raise AssertionError()
    print("inline", hex(a), load.disp, stride, hex(cmp.address), limit,
          cmp.bytes.hex(), t.read(load.address, cleanup-load.address).hex())


def inspect(t, f, x):
    a, end, l = f["start"], f["end"], f["lsda"]
    code = {i.address: i for i in md.disasm(t.read(a, end-a), a)}
    if not (sum(i.size for i in code.values()) == end-a):
        raise AssertionError()
    panic = a+x+4
    if not (code[panic].bytes[:2] == b"\xff\x15" and destination(t, code[panic]) == overflow.PANIC):
        raise AssertionError()
    data = t.read(l, 256)
    info = decode_lsda(data, 0, 0)
    header = info["header"]
    table = data[:header["call_site_table_offset"] + header["call_site_table_length"]]
    lo, hi, pad = landing(table, a, end, code, panic)
    if not ([pc for pc, i in code.items() if lo <= pc < hi and i.mnemonic == "call"] == [panic]):
        raise AssertionError()
    paths = routes(t, code, pad)
    full, = [path for path in paths if len(path) == 2]
    (cleanup, dest), (resume, _) = full
    if not (dest in t.fde):
        raise AssertionError()
    if dest == FREE:
        inline_free(t, code, a, pad, cleanup, resume)
        if not (len(paths) == 2 and ((resume, RESUME),) in paths):
            raise AssertionError()
        if not (code[cleanup].bytes[:2] == b"\xff\x15"):
            raise AssertionError()
    else:
        if not (paths == [full] and code[cleanup].bytes[0] == 0xe8):
            raise AssertionError()
    if not (code[resume].bytes[0] == 0xe8):
        raise AssertionError()
    try:
        landing(table[:-1], a, end, code, panic)
    except (IndexError, ValueError):
        pass
    else:
        raise AssertionError("truncated call-site table accepted")
    print("edge", *map(hex, (a, end, f["fde"], l, panic, lo, hi, pad, cleanup, dest, resume)),
          code[panic].bytes.hex(), code[cleanup].bytes.hex(), table.hex())
    return panic, cleanup, dest, resume


def controls(t, a, trace, checked):
    body, fields, _ = checked
    native = t.read(a, len(body))
    panic, cleanup, dest, resume = trace
    for pc, want in [(panic, overflow.PANIC), (cleanup, dest), (resume, RESUME)]:
        i = next(md.disasm(native[pc-a:], pc))
        if not (destination(t, i) == want):
            raise AssertionError()
        flipped = bytearray(native)
        flipped[pc-a] ^= 1
        if not (not census.byte_progress.compare(body, bytes(flipped), fields)["relocation_qualified"]):
            raise AssertionError()
        changed = bytearray(native)
        changed[pc-a+i.size-4] ^= 1
        if not (census.byte_progress.compare(body, bytes(changed), fields)["relocation_qualified"]):
            raise AssertionError()
        redirect = next(md.disasm(bytes(changed[pc-a:]), pc))
        if redirect.operands[0].type == capstone.x86.X86_OP_MEM:
            if not (t.rel.get(pc+i.size+redirect.disp) != want):
                raise AssertionError()
        else:
            if not (destination(t, redirect) != want):
                raise AssertionError()


def name(obj, sym):
    return sym.name or obj.sections[sym["st_shndx"]].name.removeprefix(".text.")


def binding(obj, fn, off, kind):
    sym, = [s for x, k, s, add in fn[2] if (x, k, add) == (off, kind, -4)]
    return name(obj, sym)


def qualify(t, a, fn):
    if len(fn[1]) != t.fde[a]-a:
        return None
    stats = census.byte_progress.compare(fn[1], t.read(a, len(fn[1])), census.rows_for(fn))
    return stats if stats["relocation_qualified"] else None


def children(t, objects, a, obj, fn):
    result = set()
    for x, kind, sym, add in fn[2]:
        if not (add == -4):
            raise AssertionError()
        dest = overflow.rel32(t, a+x)
        nm = name(obj, sym)
        if kind == 9:
            if nm in ALLOCATORS:
                if not (t.rel[dest] == FREE):
                    raise AssertionError()
            else:
                if not ("panic_in_cleanup" in nm and t.rel[dest] == DOUBLE):
                    raise AssertionError()
        elif nm == "_Unwind_Resume":
            if not (dest == RESUME):
                raise AssertionError()
        else:
            if not (kind in (2, 4) and dest in t.fde):
                raise AssertionError()
            child, = objects[nm]
            sub = child[1]
            result.add((hex(dest), t.fde[dest]-dest, len(sub[1]), bool(qualify(t, dest, sub)),
                        replay.digest(sub[1])))
    return tuple(sorted(result))


def match(t, frames, paths, checked, root, pattern):
    objects = defaultdict(list)
    index = defaultdict(list)
    for a, (body, _, _) in checked.items():
        index[body].append(a)
    files = sorted((root / "release/deps").glob(pattern))
    if not (files):
        raise AssertionError(root)
    for path in files:
        obj = census.Obj(path)
        for fn in obj.funcs:
            objects[fn[0]].append((obj, fn))
    matches = defaultdict(set)
    helpers = {}
    for nm, entries in objects.items():
        for obj, fn in entries:
            for a in index.get(fn[1], ()):
                if not ("SeqDeserializer" in nm and "visit_seq" in nm):
                    raise AssertionError()
                if not (qualify(t, a, fn) == checked[a][2]):
                    raise AssertionError()
                if not ([(x, k, d) for x, k, sym, d in fn[2]] == [
                    (r["offset"], r.get("kind", r.get("type")), r["addend"])
                    for r in checked[a][1]
                ]):
                    raise AssertionError()
                table = replay.unwind(t, frames[a], obj, fn)
                panic, cleanup, dest, resume = paths[a]
                if not (binding(obj, fn, panic-a+2, 9).endswith("panic_const_add_overflow")):
                    raise AssertionError()
                if not (binding(obj, fn, resume-a+1, 4) == "_Unwind_Resume"):
                    raise AssertionError()
                if dest == FREE:
                    allocator = binding(obj, fn, cleanup-a+2, 9)
                    if not (allocator in ALLOCATORS):
                        raise AssertionError()
                    matches[a].add((table, nm, allocator, ()))
                    continue
                key = binding(obj, fn, cleanup-a+1, 4)
                if not ("drop_in_place" in key and "3Vec" in key):
                    raise AssertionError()
                # Prefer the caller object when several units have local names.
                candidates = [(o, h) for o, h in objects[key] if o is obj]
                (subobj, helper), = candidates or objects[key]
                stats = qualify(t, dest, helper)
                if not (stats):
                    raise AssertionError()
                details = children(t, objects, dest, subobj, helper)
                record = (replay.digest(helper[1]), len(helper[1]), len(helper[2]),
                          stats["raw_equal_bytes"], stats["equal_non_relocation_bytes"],
                          tuple((x, k, d) for x, k, sym, d in helper[2]))
                if not (helpers.setdefault(dest, record) == record):
                    raise AssertionError()
                matches[a].add((table, nm, key, details))
    if not (matches.keys() == checked.keys()):
        raise AssertionError(sorted(map(hex, checked.keys()-matches.keys())))
    return matches, helpers


def check_children(t, matches, helpers):
    # Equal drop glue can point to two different Vec::drop implementations.
    left, right = 0x36cf4e0, 0x36d96c0
    if not (helpers[left][0] == helpers[right][0]):
        raise AssertionError()
    if not (helpers[left][-1] == helpers[right][-1]):
        raise AssertionError()
    x, y = (overflow.rel32(t, a+8) for a in (left, right))
    if not ((x, y) == (0x3da5ec0, 0x3da77d0)):
        raise AssertionError()
    if not (t.fde[x]-x != t.fde[y]-y):
        raise AssertionError()
    print("twins", hex(left), hex(x), hex(right), hex(y))
    edges = defaultdict(set)
    for variants in matches.values():
        for _, _, _, children in variants:
            for addr, extent, length, ok, digest in children:
                edges[int(addr, 16)].add((length, ok))
    if not (len(edges) == 7):
        raise AssertionError()
    if not ({a for a, comparisons in edges.items() if any(ok for n, ok in comparisons)} == {0x3da32e0}):
        raise AssertionError()
    # These independent records constrain the children without claiming that
    # a missed monomorphization was reproduced by the parent build.
    registry = overflow.registry(set(edges))
    for a in sorted(edges):
        w = registry[a]
        body, fields, stats = overflow.compare(t, w)
        print("child", hex(a), len(body), sorted(edges[a]), replay.digest(body),
              stats["raw_equal_bytes"], stats["equal_non_relocation_bytes"],
              len(fields), w["source"]["path"])


def main(roots):
    if not __debug__ or len(roots) != 2 or roots[0].resolve() == roots[1].resolve():
        raise ValueError("supply two distinct build directories, assertions enabled")
    t = census.Target()
    print("node115", census.SHA)
    sites = {a: f for a, f in overflow.sites(t).items() if f[0] == overflow.SEQ}
    cies, frames = replay.eh_frame_records(t.raw)
    frames = {f["start"]: f for f in frames if f["start"] in sites}
    if not (len(frames) == 36 and set(frames) == set(sites)):
        raise AssertionError()
    checked = {a: overflow.compare(t, w) for a, w in overflow.registry(set(sites)).items()}
    paths = {}
    print("inline start stack_displacement stride cmp limit cmp_bytes load_through_flags")
    print("edge start end fde lsda panic lo hi pad cleanup target resume panic_bytes cleanup_bytes header_and_sites")
    for a in sorted(sites):
        f = frames[a]
        if not (f["end"] == t.fde[a] and cies[f["cie"]]["personality_slot"] == 0x64efa28):
            raise AssertionError()
        paths[a] = inspect(t, f, sites[a][1])
        controls(t, a, paths[a], checked[a])
    print("controls", len(paths), "truncated tables rejected", len(paths)*3,
          "opcode flips rejected and masked redirects distinguished")
    matches, helpers = {}, {}
    for folder, (pattern, group) in MODELS.items():
        group = group or (paths.keys()-EXTRA)
        subset = {a: checked[a] for a in group}
        left, right = [match(t, frames, paths, subset, root / folder, pattern) for root in roots]
        if not (left == right):
            raise AssertionError()
        if not (not matches.keys() & left[0].keys() and not helpers.keys() & left[1].keys()):
            raise AssertionError()
        matches.update(left[0])
        helpers.update(left[1])
    if not (matches.keys() == paths.keys() and len(helpers) == 13):
        raise AssertionError()
    # A second caller type also reaches the same complete cleanup body.
    a = 0x376b890
    alt = [match(t, frames, paths, {a: checked[a]}, root/"RE-011-alt-evm-decoders",
                 "alt_evm_decode_bin-*.alt_evm_decode-*.rcgu.o.rcgu.o") for root in roots]
    if not (alt[0] == alt[1]):
        raise AssertionError()
    second, drops = alt[0]
    if not (drops == {0x36d4b30: helpers[0x36d4b30]}):
        raise AssertionError()
    if not (not (matches[a] & second[a])):
        raise AssertionError()
    matches[a].update(second[a])
    if not ({n for _, _, _, deeper in matches[a] for _, _, n, _, _ in deeper} == {164, 413}):
        raise AssertionError()
    check_children(t, matches, helpers)
    print("helper start end sha256 size fields raw outside relocations")
    for d in sorted(helpers):
        print("helper", hex(d), hex(t.fde[d]), *helpers[d])
    print("build start body_sha256 size fields raw outside symbols lsda")
    counts = Counter()
    for a in sorted(matches):
        body, fields, stats = checked[a]
        table, = {r[0] for r in matches[a]}
        print("build", hex(a), replay.digest(body), len(body), len(fields), stats["raw_equal_bytes"],
              stats["equal_non_relocation_bytes"], len(matches[a]), table)
        counts.update(size=len(body), fields=len(fields), raw=stats["raw_equal_bytes"],
                      outside=stats["equal_non_relocation_bytes"], symbols=len(matches[a]))
        for _, nm, key, deeper in sorted(matches[a]):
            print("model", hex(a), nm, key, deeper)
    print("visitors", len(matches), len({checked[a][0] for a in matches}), dict(counts))
    print("helpers", len(helpers), len({r[0] for r in helpers.values()}),
          [sum(r[i] for r in helpers.values()) for i in range(1, 5)])


if __name__ == "__main__":
    main(list(map(Path, sys.argv[1:])))

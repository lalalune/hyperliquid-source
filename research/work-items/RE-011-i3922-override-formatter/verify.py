"""Match the override strings, their formatting failure and their cleanup in both #115 workers."""
import argparse
from hashlib import sha256
from pathlib import Path
import struct
import sys

import capstone
from build import HERE, ROOT

sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uw

check = uw.require
WRITE, RESERVE, DEBUG = 0x2B7BD40, 0x231E050, 0x2B7BA60
WORKERS = (
    (0x2A098B0, 5129, 0x2A0A688, 0x410, 0x2A0AA91, 0x1F, 0x2A0ABE7),
    (0x2A07040, 10343, 0x2A077AE, 0x590, 0x2A091E0, 0x3F, 0x2A097C8),
)
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def data(img, name, va, n):
    start = img._offset(name, va)
    end = img._offset(name, va + n - 1)
    check(end - start + 1 == n, "data bounds")
    return img.data[start:end + 1]


def instructions(blob, va):
    rows = list(MD.disasm(blob, va))
    check(sum(i.size for i in rows) == len(blob), "incomplete decoding")
    return rows


def rip(row):
    arg = row.operands[-1]
    check(arg.type == capstone.CS_OP_MEM and arg.mem.base == capstone.x86.X86_REG_RIP, "RIP operand")
    return row.address + row.size + arg.mem.disp


def function(objects, name):
    hit, = [(o, sec, size) for o in objects for names, sec, at, size in o.functions()
            if name in names and at == 0]
    return hit


def relocation(obj, sec, at, kind, add):
    ty, symbol, adjustment = obj.relocations(sec)[at]
    check((ty, adjustment) == (kind, add), f"relocation at {at:#x}")
    return symbol


def section(obj, sec, at, kind=2):
    symbol = relocation(obj, sec, at, kind, -4 if kind == 2 else 0)
    _, _, dst, offset, _ = obj.syms[symbol]
    check(dst != 0 and offset == 0, "local section reference")
    return dst


def site(frame, relative_pc):
    row, = [s for s in frame["sites"] if s[0] <= relative_pc < s[0] + s[1]]
    check(row[2] > 0 and row[3] == 0, "expected cleanup")
    return row[2]


def same_pad(frame, write, panic, landing):
    check(site(frame, write) == site(frame, panic) == landing, "shared cleanup")


def match(img, item, va, label):
    obj, sec, n = item
    b, fields = obj.body(sec, 0, n)
    frame = img.frame(va)
    check(n == frame["range"], "helper extent")
    raw = img.body(va, n)
    check(all(b[i:i+w] == bytes(w) for i, w in fields), "object placeholders")
    check(uw.same_code(b, fields, raw) and obj.relaxed(sec, 0, b, raw), "helper bytes")
    check(not uw.differences(obj.frame(sec, 0), frame), "helper unwind")
    equal = sum(a == c for a, c in zip(b, raw))
    print(label, hex(va), "raw", equal, "/", n, "fixed", n - sum(w for _, w in fields),
          "unwind equal", sha256(b).hexdigest())


def local_tables(img, obj, sec):
    # Follow the local worker's Write vtable, rather than choosing a
    # function by length. The three absolute string pointers are unfilled.
    write = section(obj, sec, 0x77)
    check(struct.unpack_from("<QQ", obj.section(write), 8) == (24, 8), "String vtable")
    writer = obj.symbol(relocation(obj, write, 24, 1, 0))
    check("6String" in writer and writer.endswith("5Write9write_str"), "String writer")
    check(obj.symbol(relocation(obj, sec, 0xA0, 9, -4)).endswith("9Formatter9write_str"), "Formatter")
    lengths = obj.section(section(obj, sec, 0x86))
    check(lengths == data(img, ".rodata", 0x602E58, 24), "lengths")
    table = section(obj, sec, 0x91)
    check(obj.section(table) == bytes(24) and set(obj.relocations(table)) == {0, 8, 16}, "string pointers")
    strings = []
    for i, length in enumerate(struct.unpack("<3Q", lengths)):
        raw = obj.section(section(obj, table, i * 8, 1))
        check(len(raw) == length, "string length")
        strings.append(raw)
    check(len(set(strings)) == 3, "distinct reasons")
    return writer, strings


def literals(img, strings):
    for i, text in enumerate(strings):
        va = int(img.slots[0x6445A70 + 8*i], 16)
        check(text == data(img, ".rodata", va, len(text)), "reason order")


def panic_data(img, obj, sec):
    message = obj.section(section(obj, sec, 0x10C))
    check(len(message) == 55 and message == data(img, ".rodata", 0x60EB1C, 55), "ToString text")
    debug = section(obj, sec, 0x113)
    check(obj.section(debug) == data(img, ".data.rel.ro", 0x644DCB8, 32), "Debug table bytes")
    check(set(obj.relocations(debug)) == {24}, "Debug method count")
    method = obj.symbol(relocation(obj, debug, 24, 1, 0))
    check(method.endswith("5ErrorNtB5_5Debug3fmt") and img.slots[0x644DCD0] == hex(DEBUG), "fmt::Error")
    loc = section(obj, sec, 0x11A)
    check(obj.section(loc) == data(img, ".data.rel.ro", 0x644DAC8, 24), "panic Location")
    n, line, col = struct.unpack_from("<QII", obj.section(loc), 8)
    path = obj.section(section(obj, loc, 0, 1))[:n]
    check(path == data(img, ".rodata", int(img.slots[0x644DAC8], 16), n), "source path")
    check((line, col) == (2916, 14) and path.endswith(b"/alloc/src/string.rs"), "ToString location")
    check(obj.symbol(relocation(obj, sec, 0x12A, 9, -4)).endswith("6result13unwrap_failed"), "panic")
    print("compiled literals", len(message), "panic bytes", path.decode(), line, col)
    return method


def cold_block(candidate, target, slot):
    check(len(candidate) == len(target) == 39, "cold extent")
    fields = {p+i for p in (3, 10, 17, 33) for i in range(4)}
    check(all(candidate[i] == 0 for i in fields), "unplaced cold references")
    diffs = [i for i in range(39) if i not in fields and candidate[i] != target[i]]
    check(diffs == [25] and (candidate[25], target[25]) == (7, slot), "cold fixed bytes")


def target_path(img, params, candidate):
    start, size, read, tmp, panic, slot, landing = params
    frame = img.frame(start)
    check(frame["range"] == size, "worker FDE")
    ops = instructions(img.body(read, 90), read)
    check([i.mnemonic for i in ops] == ["movzx", "mov", "mov", "mov", "shl", "lea", "mov", "lea",
                                      "mov", "lea", "call", "test", "jne"], "text arm")
    for i, value in enumerate((0, 1, 0)):
        check(ops[1+i].op_str == f"qword ptr [rsp + {tmp + i*8:#x}], {value}", "initial String")
    check(ops[4].op_str == "eax, 3", "index stride")
    check((rip(ops[5]), rip(ops[7])) == (0x602E58, 0x6445A70), "two tables")
    check(ops[6].op_str == "rdx, qword ptr [rax + rcx]" and
          ops[8].op_str == "rsi, qword ptr [rax + rcx]", "pointer and length")
    check(ops[9].op_str == f"rdi, [rsp + {tmp:#x}]" and ops[10].operands[0].imm == WRITE, "writer call")
    check(ops[11].op_str == "al, al" and ops[12].operands[0].imm == panic, "error test")
    body = img.body(panic, 39)
    cold_block(candidate, body, slot)
    seq = instructions(body, panic)
    check([rip(s) for s in seq[:3]] == [0x60EB1C, 0x644DCB8, 0x644DAC8], "panic references")
    check(rip(seq[5]) == 0x64DF6A0 and img.slots[0x64DF6A0] == "0x1680c30", "panic slot")
    same_pad(frame, ops[10].address - start, seq[5].address - start, landing - start)
    # The capacity test skips the allocator call. Both paths retain the
    # input cleanup that follows. The register saving the exception varies.
    end = {0x410: 0x2A0AC0A, 0x590: 0x2A097EE}[tmp]
    cleanup = instructions(img.body(landing, end - landing), landing)
    check(cleanup[1].op_str == f"rsi, qword ptr [rsp + {tmp:#x}]", "capacity")
    check(cleanup[3].op_str == "rsi, rsi" and cleanup[4].mnemonic == "je" and
          cleanup[4].operands[0].imm == end, "zero capacity exit")
    check(cleanup[5].op_str == f"rdi, qword ptr [rsp + {tmp+8:#x}]" and
          cleanup[6].op_str == "edx, edx" and rip(cleanup[7]) == 0x64DF4A0 and
          img.slots[0x64DF4A0] == "0x635de30", "string free")
    print(hex(start), size, "write", hex(ops[10].address), "panic", hex(panic), "pad", hex(landing),
          "stack", hex(tmp), "cold fixed 22/23, differing offset +25")


def helper_edges(img, local, thin, writer, reserve, method):
    # The two profiles make different inlining and specialization choices.
    owner, sec, size = function(thin, "worker")
    check(size == 329 and owner.symbol(relocation(owner, sec, 0x91, 4, -4)) == reserve,
          "inlined write in ThinLTO")
    check(owner.symbol(relocation(owner, sec, 0xAD, 9, -4)) == "memcpy", "inline copy")
    check(function([local], method)[2] == 21, "local Debug extent")
    check(function([local], reserve)[2] == 127, "local reserve extent")
    check(function(thin, method)[2] == 25, "linked Debug extent")
    check(function([local], writer)[2] == 108, "String writer extent")
    owner, sec, _ = function(thin, "describe")
    table = section(owner, sec, 6)
    check(owner.symbol(relocation(owner, table, 24, 1, 0)) == method, "thin Debug method")
    owner, sec, _ = function(thin, reserve)
    for pos in (0x13, 0x8A):
        sym = owner.symbol(relocation(owner, sec, pos, 9, -4))
        check(sym.endswith("7raw_vec12handle_error"), "allocation error reference")
        ins, = instructions(img.body(RESERVE + pos - 2, 6), RESERVE + pos - 2)
        check(rip(ins) == 0x64DF498 and img.slots[0x64DF498] == "0x141e264", "allocation error slot")
    sym = owner.symbol(relocation(owner, sec, 0x60, 4, -4))
    check("finish_grow" in sym, "grow symbol")
    ins, = instructions(img.body(RESERVE + 0x5F, 5), RESERVE + 0x5F)
    check(ins.operands[0].imm == 0x231DC90, "grow destination")
    size = function(thin, sym)[2]
    check(size == 382 and img.frame(0x231DC90)["range"] == 233, "open grow extent")
    print("local Debug/reserve 21/127, thin 25/142; system allocator finish_grow: 382 vs 233")
    ins, = instructions(img.body(WRITE + 0x2C, 6), WRITE + 0x2C)
    symbols = list(img._symtab(".dynsym", ".dynstr"))
    section_header = img.secs[".rela.dyn"]
    relas = img.data[section_header["offset"]:][:section_header["size"]]
    slot = rip(ins)
    imports = [(info & 0xffffffff, symbols[info >> 32][0], add)
               for offset, info, add in struct.iter_unpack("<QQq", relas) if offset == slot]
    check(imports == [(6, "memcpy", 0)], "copy import")


def local_cleanup(obj, sec, code):
    # Track the initialized temporary before formatting and its capacity
    # branch after either throwing call, without treating stack offsets as ABI.
    setup = instructions(code[0x46:0x61], 0x46)
    check([r.mnemonic for r in setup] == ["mov"] * 3, "local initialization")
    check([r.op_str for r in setup] == ["qword ptr [rsp + 8], 0", "qword ptr [rsp + 0x10], 1",
                                        "qword ptr [rsp + 0x18], 0"], "local String")
    check(instructions(code[0xA6:0xA8], 0xA6)[0].operands[0].imm == 0x109, "local error branch")
    pad = instructions(code[0x130:0x13D], 0x130)
    check(pad[1].op_str == "rsi, qword ptr [rsp + 8]" and pad[2].op_str == "rsi, rsi" and
          pad[3].mnemonic == "jne" and pad[3].operands[0].imm == 0x14D, "local capacity check")
    free = instructions(code[0x14D:0x15D], 0x14D)
    check(free[0].op_str == "rdi, qword ptr [rsp + 0x10]" and free[1].op_str == "edx, 1" and
          obj.symbol(relocation(obj, sec, 0x159, 9, -4)).endswith("14___rust_dealloc"), "local free")


GROW = 0x231DC90
ALLOCATIONS = (
    (0x6F, "_rjem_rallocx", 0x64DF580, 0x635A790),
    (0x7D, "_rjem_realloc", 0x64DF588, 0x635A7A0),
    (0xA8, "_rjem_mallocx", 0x64DF590, 0x63577F0),
    (0xB3, "_rjem_malloc", 0x64DF480, 0x6355830),
)


def allocator_links(img, grow, s):
    check(set(grow.relocations(s)) == {p for p, *_ in ALLOCATIONS}, "grow calls")
    for pos, name, slot, function_va in ALLOCATIONS:
        check(grow.symbol(relocation(grow, s, pos, 9, -4)) == name, "allocator symbol")
        ins, = instructions(img.body(GROW + pos - 2, 6), GROW + pos - 2)
        check(ins.mnemonic == "call" and rip(ins) == slot and
              img.slots[slot] == hex(function_va), "allocator GOT")


def jemalloc(img, directory, writer, method):
    # Select definitions in this crate, excluding copies in libstd.
    objects = [uw.Object(p.read_bytes()) for p in sorted(directory.glob("worker.worker.*.rcgu.o"))]
    write, sw, nw = function(objects, writer)
    match(img, (write, sw, nw), WRITE, "jemalloc String writer")
    match(img, function(objects, method), DEBUG, "jemalloc Debug")
    reserve = write.symbol(relocation(write, sw, 0x5F, 4, -4))
    check("do_reserve_and_handle" in reserve, "jemalloc reserve edge")
    owner, sec, _ = function(objects, "worker")
    check(owner.symbol(relocation(owner, sec, 0x93, 4, -4)) == reserve, "worker to shared reserve")
    check(owner.symbol(relocation(owner, sec, 0xAF, 9, -4)) == "memcpy", "worker copy")
    check(owner.symbol(relocation(owner, sec, 0xEB, 9, -4)) == "_rjem_sdallocx", "worker free")
    obj, sr, nr = function(objects, reserve)
    match(img, (obj, sr, nr), RESERVE, "jemalloc reserve")
    symbol = obj.symbol(relocation(obj, sr, 0x60, 4, -4))
    check("finish_grow" in symbol, "jemalloc grow edge")
    grow, sg, ng = function(objects, symbol)
    match(img, (grow, sg, ng), GROW, "jemalloc grow")
    allocator_links(img, grow, sg)
    # All four external references have the same type, addend and
    # placeholder. A symbol swap must be caught separately.
    calls = grow.relocations(sg)
    count = 0
    for i in calls:
        for j in calls:
            if i == j:
                continue
            original = calls[i]
            try:
                calls[i] = calls[j]
                allocator_links(img, grow, sg)
            except ValueError as err:
                check(str(err) == "allocator symbol", "wrong control failure")
                count += 1
            finally:
                calls[i] = original
    check(count == 12, "missed allocator swap")
    print("12 crossed allocator calls rejected")


def audit(out):
    img = uw.load_target()
    print("node 115", uw.SHA256)
    local = uw.Object((out / "local/worker.o").read_bytes())
    thin = [uw.Object(p.read_bytes()) for p in sorted((out / "thin").glob("worker.worker.*.rcgu.o"))]
    _, sec, size = function([local], "worker")
    check(size == 384, "local model size")
    code = local.section(sec)
    writer, strings = local_tables(img, local, sec)
    literals(img, strings)
    method = panic_data(img, local, sec)
    same_pad(local.frame(sec, 0), 0x9E, 0x128, 0x130)
    local_cleanup(local, sec, code)
    block = code[0x109:0x130]
    for params in WORKERS:
        target_path(img, params, block)
    match(img, function([local], writer), WRITE, "local String writer")
    obj, s, n = function(thin, writer)
    match(img, (obj, s, n), WRITE, "thin String writer")
    reserve = obj.symbol(relocation(obj, s, 0x5F, 4, -4))
    check("do_reserve_and_handle" in reserve, "reserve symbol")
    check(obj.symbol(relocation(obj, s, 0x2E, 9, -4)) == "memcpy", "copy symbol")
    check(instructions(img.body(WRITE+0x5E, 5), WRITE+0x5E)[0].operands[0].imm == RESERVE, "reserve call")
    match(img, function(thin, reserve), RESERVE, "thin reserve")
    debug = function(thin, method)
    match(img, debug, DEBUG, "thin formatter")
    text = debug[0].section(section(debug[0], debug[1], 14))
    check(text == data(img, ".rodata", 0x60C183, 5), "formatter output")
    helper_edges(img, local, thin, writer, reserve, method)
    jemalloc(img, out / "jemalloc/target/release/deps", writer, method)
    return img, strings, block


def controls(img, strings, block):
    def reject(fn, *args):
        try:
            fn(*args)
        except ValueError:
            return
        raise ValueError("control passed")

    reject(literals, img, strings[::-1])  # The outer two messages have the same length.
    for i, original in enumerate(strings):
        for j in range(len(original)):
            bad = bytearray(original)
            bad[j] ^= 1
            changed = strings.copy()
            changed[i] = bad
            reject(literals, img, changed)
    for root, _, begin, _, panic, slot, landing in WORKERS:
        for i in range(len(block)):
            wrong = bytearray(block)
            wrong[i] ^= 1
            reject(cold_block, wrong, img.body(panic, 39), slot)
        frame = img.frame(root)
        reject(same_pad, frame, begin + 77 - root, panic + 31 - root, landing + 1 - root)
    print("rejected reversed messages, 92 text changes, 78 block changes and two displaced pads")


def check_manifest():
    names = ("Cargo.lock", "README.md", "build.py", "offline.log", "verify.py", "worker.rs")
    expected = "".join(f"{sha256((HERE / n).read_bytes()).hexdigest()}  {n}\n" for n in names)
    check((HERE / "MANIFEST.sha256").read_bytes() == expected.encode(), "manifest")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("objects", type=Path)
    path = parser.parse_args().objects
    check_manifest()
    controls(*audit(path))

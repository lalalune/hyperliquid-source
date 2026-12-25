"""Two typed Rust bodies, the inline loop, and the warmed single-leaf gate."""
from collections import Counter
import struct

from gate_capture import (INIT, ITER, POLLS, STATIC, X, compare, decode, expect, fmt,
                     need, rip, sha)
from gate_objects import load

GATES = (0x2AEB90A, 0x2CB6F2A)
PANICS = (0x2AEE5D9, 0x2CB9B3E)
MASK = (1 << 64) - 1


def linked(c, function, start):
    code = bytes.fromhex(function["code"])
    target = c.body(start)
    result = compare(code, target, function["fields"])
    need(result["relocation_qualified"], f"unequal fixed bytes at {start:#x}")
    refs, constants = [], []
    for f in function["fields"]:
        pos = start+f["offset"]
        displacement, = struct.unpack("<i", c.data(pos, 4))
        dest = pos+4+displacement
        ref = c.rel.get(dest) or c.symbols.get(dest)
        need(f["addend"] == -4, "field addend")
        if "constant" in f:
            data = c.data(dest, 20)
            need(f["constant"] == data.hex(), "wrong static member")
            constants.append(data)
        elif "location" in f:
            need(c.location(dest) == f["location"], "iterator Location")
            ref = f["location"]
        elif f["symbol"] == "memcmp":
            need(ref == "memcmp", "comparison slot")
        elif f["symbol"].endswith("13unwrap_failed"):
            need(ref == 0x1680C10, "iterator panic")
        elif f["symbol"].endswith("16panic_in_cleanup"):
            need(ref == 0x1680CAB, "cleanup panic")
        elif "12insert_entry" in f["symbol"]:
            need(dest == 0x370BED0, "insert entry")
        elif "4Drop4drop" in f["symbol"]:
            need(dest == 0x392EA10, "map drop")
        else:
            need(f["symbol"] == "_Unwind_Resume" and dest == 0x63F0A50, "unwind")
            ref = c.plt(dest)
            need(ref == (0x64EE178, "_Unwind_Resume"), "unwind slot")
        refs.append([f["offset"], dest, ref])
    result.update(start=start, source_sha256=sha(code), target_sha256=sha(target), references=refs)
    return result, constants


def members(c, constants):
    ins = c.ops(INIT)
    def imm(pc, width):
        return (ins[pc].operands[-1].imm % (1 << (8*width))).to_bytes(width, "little")
    expect(ins, 0x46E8BC2, "mov qword ptr [rsp + 0x60], rax")
    expect(ins, 0x46E8BEB, "mov qword ptr [rsp + 0x58], rax")
    first = imm(0x46E8BE1, 8) + imm(0x46E8BB8, 8) + imm(0x46E8BC7, 4)
    keys = [first] + constants
    need(len(keys) == 5 and keys == sorted(set(keys)), "five distinct sorted addresses")
    need(c.rel[STATIC] == INIT and int.from_bytes(c.data(STATIC+24, 4), "little") == 3,
         "pre-initialization union")
    return keys


def loop(ops, pc, dest, miss, stack):
    after = expect(ops, pc, "mov rdi, r14", f"call {dest:#x}", "test rax, rax", f"je {miss:#x}",
                   "movdqu xmm0, xmmword ptr [rax]", "movd xmm1, dword ptr [rax + 0x10]",
                   f"movd xmm2, dword ptr [rsp + {stack+16:#x}]",
                   f"pcmpeqb xmm0, xmmword ptr [rsp + {stack:#x}]",
                   "pcmpeqb xmm2, xmm1", "pand xmm0, xmm2", "pmovmskb eax, xmm0",
                   "cmp eax, 0xffff", f"jne {pc:#x}")
    return [i for p, i in ops.items() if pc <= p < after]


def loops(c, functions):
    gate = functions["startup"]
    tail = functions["advance"]
    def points_at(field, offset, target):
        return (field["kind"] == 4 and field["addend"] == -4 and field["offset"] == offset
                and field["section"] == ".text." + target["symbol"])
    need(tail["code"] == "e900000000" and points_at(tail["fields"][0], 1, functions["iterator"])
         and points_at(gate["fields"][-1], 244, tail), "iterator binding")
    compiled = loop(decode(bytes.fromhex(gate["code"]), 0), 0xF0, 0xF8, 0x129, 0x50)
    results = []
    for k, (base, gate) in enumerate(zip(POLLS, GATES)):
        ins = c.ops(base)
        expect(ins, gate, "cmp byte ptr [rbx + 0x72], 3", f"jne {gate+0x1a4:#x}",
               f"mov byte ptr [rsp + {(0x20, 0x18)[k]:#x}], r14b")
        temp = (0x1880, 0x3E0)[k]
        expect(ins, gate-0xe2, f"lea rdi, [rsp + {temp:#x}]")
        need(c.rel[rip(ins[gate-0xda])] == 0x16A22E0, "address producer")
        expect(ins, gate-0x73, f"movups xmm0, xmmword ptr [rsp + {temp:#x}]",
               "movaps xmmword ptr [rsp + 0x2f30], xmm0", f"mov eax, dword ptr [rsp + {temp+16:#x}]",
               "mov dword ptr [rsp + 0x2f40], eax")
        target = loop(ins, gate+0xa6, ITER, gate+0x155, 0x2f30)
        expect(ins, gate+0xe5, f"jmp {gate+0x1a4:#x}")
        raw_equal = [i for i, (x, y) in enumerate(zip(compiled, target)) if x.bytes == y.bytes]
        changed = [[x.address, fmt(x), y.address, fmt(y)] for x, y in zip(compiled, target)
                   if x.bytes != y.bytes]
        results.append(dict(start=gate+0xa6, end=gate+0xe5, raw_equal_indices=raw_equal,
                            differences=changed, source_bytes=sum(x.size for x in compiled)))
    return results


def run_to(m, pc, stops, seen, probe=None):
    for _ in range(500):
        if pc in stops:
            return pc
        if probe:
            probe(m, pc)
        if pc not in m.cache:
            m.cache[pc] = X.decode(m.read_code, pc)
        seen.add(pc)
        pc = m.step(m.cache[pc])
    raise ValueError("gate step limit")


def setup(c, keys):
    m = X.Machine(c.image)
    m.real = {ITER}
    leaf = X.HEAP_BASE + 0x1000
    m.memory.statics.update({STATIC:leaf, STATIC+8:0, STATIC+16:len(keys), STATIC+24:0})
    m.memory.write(leaf, 8, 0)
    m.memory.write(leaf+0xe6, 2, len(keys))
    m.memory.put_bytes(leaf+8, b"".join(keys))
    return m


def walk(m, gate, addr, seen, flags=0):
    m.regs = [X.POISON]*16
    m.regs[X.RSP] = sp = X.STACK_TOP - 0x8000
    m.regs[X.RBX] = X.HEAP_BASE
    word = sum(((flags >> i) & 1) << (8*i) for i in range(5))
    m.regs[X.R13], m.regs[X.R14] = word, word & 1
    m.regs[X.R15] = X.HEAP_BASE+0x78
    m.memory.write(sp+0x50, 8, word)
    m.memory.write(sp+0x58, 8, 0)
    m.memory.write(m.regs[X.R15], 8, 0 if flags & 32 else 1 << 63)
    m.memory.write(X.HEAP_BASE+0x72, 1, 3)
    m.memory.put_bytes(sp+0x2f30, addr)
    visits = []

    def observe(m, pc):
        if pc == gate+0xae:
            visits.append(m.regs[X.RAX])
    result = run_to(m, gate, {gate+0x155, gate+0x1a4}, seen, observe)
    need(m.regs[X.RSP] == sp, "iterator stack")
    return result == gate+0x1a4, visits

def probes(keys):
    yield bytes(20)
    yield bytes([255])*20
    for item in keys:
        yield item
        for bit in range(160):
            yield (int.from_bytes(item, "little") ^ (1 << bit)).to_bytes(20, "little")


def differential(c, gate, panic, keys, expected):
    m, seen = setup(c, keys), set()
    # The branch tests use actual discriminants. Stop before unrelated configuration
    # work and use synthetic spills for the separated membership fragment.
    mode = gate - 0x332
    m.regs[X.RBX] = X.HEAP_BASE
    bypass = {}
    for value in (1, 2):
        m.memory.write(X.HEAP_BASE+0x38, 1, value)
        bypass[value] = run_to(m, mode, {mode+10, gate+0x200}, seen) != mode+10
    skipped = {}
    for value in range(4):
        m.memory.write(X.HEAP_BASE+0x72, 1, value)
        skipped[value] = run_to(m, gate, {gate+10, gate+0x1a4}, seen) != gate+10
    allowed = 0
    for flags in range(64):
        hit, _ = walk(m, gate, bytes(20), seen, flags)
        need(not hit, "nonmember")
        end = run_to(m, gate+0x155, {gate+0x1a4, panic}, seen)
        if end != panic:
            allowed |= 1 << flags
    need(allowed == 1, "assertion bitmap")
    result, lengths = bytearray(), Counter()
    leaf = X.HEAP_BASE+0x1000
    for addr in probes(keys):
        hit, visits = walk(m, gate, addr, seen)
        expected_keys = keys.index(addr)+1 if addr in keys else len(keys)
        expected_visits = [leaf+8+20*i for i in range(expected_keys)] + ([] if addr in keys else [0])
        need(hit == (addr in keys) and visits == expected_visits, "iterator order or equality")
        lengths[len(visits)] += 1
        for mode in (1, 2):
            for chain in range(4):
                bitmap = MASK if bypass[mode] or skipped[chain] or hit else allowed
                result += struct.pack("<Q", bitmap)
    need(sha(result) == expected, "Rust matrix disagrees")
    return dict(mode_bypass=bypass, chain_bypass=skipped, nonmember=allowed, visits=lengths,
                bytes=len(result), matrix_sha256=sha(result), decoded_sites=len(seen),
                iterator_sites=sum(ITER <= pc < ITER+534 for pc in seen))


def inspect(c):
    doc = load()
    functions = doc["functions"]
    init, constants = linked(c, functions["build_set"], INIT)
    it, _ = linked(c, functions["iterator"], ITER)
    keys = members(c, constants)
    matrices = [differential(c, gate, panic, keys, doc["matrix_sha256"]) for gate, panic in zip(GATES, PANICS)]
    return dict(initializer=init, iterator=it, loops=loops(c, functions), members_sha256=sha(b"".join(keys)),
                matrices=matrices)

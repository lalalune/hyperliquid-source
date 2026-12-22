"""Static checks for this collector's CFI and cleanup-only LSDA."""
import struct
from capstone import Cs, CS_ARCH_X86, CS_MODE_64


def check(condition, what):
    if not condition:
        raise ValueError(what)


def rows(table):
    # No LPStart or type table. The call-site table uses ULEB128.
    check(table[:3] == b"\xff\xff\x01", "LSDA encoding")
    pos = 3

    def uleb():
        nonlocal pos
        result = 0
        for shift in range(0, 35, 7):
            check(pos < len(table), "truncated ULEB")
            value = table[pos]
            pos += 1
            result |= (value & 127) << shift
            if value < 128:
                return result
        raise ValueError("oversize ULEB")

    size = uleb()
    end = pos + size
    result = [[uleb() for _ in range(4)] for _ in range(2)]
    check(pos == end and table[end:] == bytes(-end % 4), "call-site length or padding")
    return result


def inspect(body, fde, table, cap, buf):
    instructions = list(Cs(CS_ARCH_X86, CS_MODE_64).disasm(body, 0))
    calls = [i for i in instructions if i.mnemonic == "call"]
    ret, = [i for i in instructions if i.mnemonic == "ret"]
    landing = ret.address + ret.size
    start = instructions[instructions.index(calls[1])-1]
    check(start.mnemonic == "lea" and start.op_str.startswith("rsi, [rsp + "), "key argument")
    end = calls[5].address + calls[5].size
    sites = rows(table)
    check(sites == [[start.address, end-start.address, landing, 0], [end, len(body)-end, 0, 0]],
          "cleanup boundaries")
    check([i for i, op in enumerate(calls, 1) if start.address <= op.address < end] ==
          [2, 3, 4, 5, 6], "protected calls")
    tail = [(i.mnemonic, i.op_str) for i in instructions if i.address >= landing]
    check(tail == [
        ("mov", "r15, rax"), ("cmp", cap + ", 0"), ("je", hex(calls[-1].address-3)),
        ("mov", "rsi, " + cap), ("shl", "rsi, 5"), ("mov", "rdi, " + buf),
        ("xor", "edx, edx"), ("call", calls[-2].op_str), ("mov", "rdi, r15"),
        ("call", calls[-1].op_str)], "free or resume")
    check(struct.unpack_from("<I", fde, 12)[0] == len(body) and fde[16] == 4, "FDE range")
    # Six push instructions and the frame allocation advance to +17. The
    # only advance_loc2 spans from there through the matching add rsp.
    restore = instructions[instructions.index(ret)-7]
    check([(i.mnemonic, i.op_str) for i in [instructions[6], restore]] ==
          [("sub", "rsp, 0xe8"), ("add", "rsp, 0xe8")], "stack adjustment")
    advance = restore.address + restore.size - (instructions[6].address + instructions[6].size)
    check(fde[55:58] == b"\x03" + struct.pack("<H", advance), "advance_loc2")
    return dict(fde=fde.hex(), lsda=table.hex(), sites=sites, advance=advance, landing=landing)


def compare(z, node, frame, fn, target):
    obj, syms, sym, sec = fn
    cie, fde, table = z["unwind"](obj, sym, syms)
    tc, tf = (z["record"](node.read(frame[k], 128), 0) for k in ("cie", "fde"))
    tt = node.read(frame["lsda"], len(table))

    def resolve(record, base, offset):
        return base + offset + struct.unpack_from("<i", record, offset)[0]

    check(frame["fde"]+4-struct.unpack_from("<I", tf, 4)[0] == frame["cie"] and
          resolve(tf, frame["fde"], 8) == frame["start"] and
          resolve(tf, frame["fde"], 17) == frame["lsda"], "target FDE links")
    slot = resolve(tc, frame["cie"], 19)
    check(slot == 0x64efa28 and node.relative(slot) == 0x5cad7b0 and
          cie == tc[:19]+bytes(4)+tc[23:], "personality")
    check(fde[21:56] == tf[21:56] and fde[58:] == tf[58:]+bytes(4), "remaining CFI")
    result = dict(cie=cie.hex(), target_cie=tc.hex(), slot=hex(slot))
    for name, body, record, lsda, capacity, pointer in [
            ("target", target, tf, tt, "8", "0x10"),
            ("probe", sec.data(), fde, table, "0x10", "0x18")]:
        cap, buf = [f"qword ptr [rsp + {slot}]" for slot in (capacity, pointer)]
        result[name] = inspect(body, record, lsda, cap, buf)
        for bad, index in [(record, 56), (lsda, 6), (lsda, 8), (lsda, 10)]:
            changed = bytearray(bad)
            changed[index] ^= 1
            try:
                inspect(body, changed if bad is record else record,
                        changed if bad is lsda else lsda, cap, buf)
            except ValueError:
                continue
            raise ValueError("accepted altered cleanup metadata")
    return result

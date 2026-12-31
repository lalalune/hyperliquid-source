"""Static RE-001 #3906. Run with python3 -I from the repository root."""
from hashlib import sha256
import json
from pathlib import Path
from struct import iter_unpack, unpack, unpack_from
import capstone

A = 0x1545390
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def check(ok):
    if not ok:
        raise ValueError("unexpected evidence")


def digest(data):
    return sha256(data).hexdigest()


def instructions(data, start):
    seq = list(md.disasm(data, start))
    check(sum(i.size for i in seq) == len(data))
    return seq


def rows(data):
    # LSDA with omitted LPStart, indirect PC-relative type entries, ULEB sites
    check(data[:4] == bytes.fromhex("ff9b2101"))
    pos = 5
    end = pos + data[4]

    def uleb():
        nonlocal pos
        value = 0
        for shift in range(0, 35, 7):
            check(pos < end <= len(data))
            b = data[pos]
            pos += 1
            value |= (b & 127) << shift
            if b < 128:
                return value
        raise ValueError("oversized field")

    result = []
    while pos < end:
        start, size, pad, action = (uleb() for _ in range(4))
        result.append((A + start, A + start + size, A + pad if pad else 0, action))
    check(result == [
        (0x15453d4, 0x1545408, 0x15458c7, 0),
        (0x1545408, 0x154588b, 0, 0),
        (0x154588b, 0x15458a3, 0x15458c7, 0),
        (0x15458a3, 0x15458de, 0, 0),
        (0x15458de, 0x15458e9, 0x15458eb, 1)])
    check(data[end:end+2] == b"\x7f\x00")
    return result


def rejected(name, fn):
    try:
        fn()
    except ValueError:
        print("rejected", name, flush=True)
    else:
        raise ValueError(name)


old = Path("research/work-items/RE-001-node115-foundation-critical-counts/records.json").read_bytes()
check(digest(old) == "a48cfab44001692c574c924c3fac617027517a7bf12ae7f2972505ccdd23d2e9")
rec = json.loads(old)["negative"][hex(A)]
prior = bytes.fromhex(rec["source_hex"])
print("RE-001 #3906 node115", SHA, "VA", hex(A), flush=True)
print("prior records", digest(old), "source", len(prior), digest(prior), flush=True)
print("prior relocations", rec["relocations"], flush=True)
for i in instructions(prior, 0):
    if i.mnemonic in ("call", "lock cmpxchg"):
        print("prior +%#x" % i.address, i.mnemonic, i.op_str, flush=True)

with Path("artifacts/node/115/hl-node").open("rb") as f:
    h = sha256()
    for chunk in iter(lambda: f.read(1 << 20), b""):
        h.update(chunk)
    check(h.hexdigest() == SHA)

    def read(offset, size):
        f.seek(offset)
        return f.read(size)

    # Digest-specific file offsets. Header, frames and LSDA are VA=file.
    hdr = 0xb9ea40
    check(read(hdr, 4) == bytes.fromhex("011b033b"))
    start, frame = unpack("<ii", read(hdr + 12 + 2520 * 8, 8))
    frame += hdr
    check(hdr + start == A and frame == 0x104fbe8)
    size, back, pc, length, aug, rel = unpack("<IIiIBi", read(frame, 21))
    cie = frame + 4 - back
    check((size, frame + 8 + pc, length, aug) == (80, A, 1377, 4))
    check(cie == 0x103d604 and read(cie + 9, 4) == b"zPLR")
    check(read(cie + 23, 2) == b"\x1b\x1b")
    lsda = frame + 17 + rel
    check(lsda == 0x179544)
    data = read(lsda, 36)
    print("CIE", hex(cie), "FDE", hex(frame), "LSDA", hex(lsda), data.hex(), flush=True)
    sites = rows(data)
    body = read(A - 4096, length)
    check(digest(body) == rec["target_body_sha256"] and len(prior) == 1352)
    print("target", length, digest(body), "extent mismatch", length - len(prior), flush=True)
    ins = instructions(body, A)
    by_va = {i.address: i for i in ins}
    calls = [i for i in ins if i.mnemonic == "call"]
    for lo, hi, pad, action in sites:
        check(all(v in by_va for v in (lo, hi) if v) and (not pad or pad in by_va))
        print("%#x..%#x pad=%#x action=%d" % (lo, hi, pad, action),
              [hex(i.address) for i in calls if lo <= i.address < hi], flush=True)
    check(calls[-1].address == sites[-1][2])
    check(all(sum(lo <= i.address < hi for lo, hi, _, _ in sites) == 1
              for i in calls[:-1]))
    rela = {slot: (info, val) for slot, info, val in
            iter_unpack("<QQq", read(0x6be8, 0x163cc8 + 0x1a10))}

    def slot(i):
        check(i.operands[0].mem.base == capstone.x86.X86_REG_RIP)
        return i.address + i.size + i.disp

    def resolve(addr):
        info, val = rela[addr]
        if info == 8:
            return hex(val)
        check(info & 0xffffffff in (6, 7))
        name, = unpack("<I", read(0x340 + (info >> 32) * 24, 4))
        return read(0x3af0 + name, 64).split(b"\0")[0].decode()

    for i in ins:
        if i.address >= 0x15458c7 or i in calls or i.mnemonic == "lock cmpxchg" or i.address in (
                0x15453b1, 0x15455b6, 0x15456c3, 0x15456f5, 0x15457d5, 0x1545852, 0x1545855):
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str, flush=True)
    for i in calls:
        if i.address == 0x15453dc:
            check(i.op_str == "qword ptr [r12]")
            continue
        if i.address == 0x1545648:
            load = by_va[0x15455b6]
            addr = load.address + load.size + load.disp
            check(i.op_str == "rbx" and addr == 0x64df9f8 and resolve(addr) == "bcmp")
        elif i.address == 0x15458d9:
            plt = i.operands[0].imm
            addr = slot(instructions(read(plt - 4096, 6), plt)[0])
            check(resolve(addr) == "_Unwind_Resume")
        else:
            addr = slot(i)
        print(hex(i.address), hex(addr), resolve(addr), flush=True)

    def lock_edges(slots):
        check(slots == [0x64e0f38, 0x64e0f38, 0x64df4c0])
        check([resolve(x) for x in slots] == ["0x5bb5650", "0x5bb5650", "0x1680cab"])

    edges = [slot(by_va[x]) for x in (0x154585a, 0x15458e3, 0x15458eb)]
    lock_edges(edges)
    for va, n, expected in [
        (0x5bb5650, 885, "4eda0eff3310a0ba59b0a0fa1f208cf48e2ec5499b3ad5e48c99b8b93df628de"),
        (0x1680cab, 20, "7604c0d4f26a7d70e59c5dcb8a39928bfd7207a5d4439d91d8fb1e50be9846e7")]:
        check(digest(read(va - 4096, n)) == expected)
        print("catalogue helper", hex(va), n, expected, flush=True)
    for index, label in [(6, "extended hour range"), (18, "changed growth pad"),
                         (31, "removed nested action")]:
        bad = bytearray(data)
        bad[index] ^= 1
        rejected(label, lambda: rows(bad))
    rejected("cleanup routed to acquire", lambda: lock_edges([edges[0], 0x64e01f8, edges[2]]))

"""Static RE-011 comparison of retained Rust exception paths. MIT."""
import hashlib
import json
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP, CS_OP_IMM
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
root = Path(sys.argv[1])
baseline = sys.argv[2] == "baseline"
assert baseline or sys.argv[2] == "replay"
src = root / "research/work-items/RE-011-node115-i3918-step2-a"
node = (root / "artifacts/node/115/hl-node").open("rb")
digest = hashlib.file_digest(node, "sha256").hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest, sys.argv[2])
elf = ELFFile(node)
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def read(va, size):
    offset, = elf.address_offsets(va, size)
    node.seek(offset)
    data = node.read(size)
    assert len(data) == size
    return data


def pinned(name, sha):
    data = (src / name).read_bytes()
    assert hashlib.sha256(data).hexdigest() == sha
    return data


raw = pinned("raw.bin", "354c3ffc03d18831b1dfb539f807e871d82937d5adfc75762e088f62b84cd646")
placed = pinned("placed.bin", "c219a2b33e4b66b471c2506421974b3525681daa55fb5db3d0539725cb5a20ff")
meta = json.loads(pinned("compiled.json", "aa154c4f2105412e0495f21088a1cf1b85ce547fdf1af5575a00544ceaa28e56"))
refs = json.loads(pinned("records.json", "fadeaa34a696524cf0c78ab475aa7f28d9c9155204db317d90c8618dd86d5875"))


def decode(body, va):
    ins = list(md.disasm(body, va))
    assert sum(i.size for i in ins) == len(body)
    return ins


def end(i):
    return i.address + i.size


def uleb(n):
    assert n >= 0
    return bytes([n]) if n < 128 else bytes([128 | (n & 127)]) + uleb(n >> 7)


def table(rows):
    # Omitted LPStart, indirect pcrel sdata4 types, ULEB call sites.
    sites = b"".join(uleb(x) for row in rows for x in row)
    # Empty exception specification for terminate, catch-all for catch_unwind.
    rest = b"\x01" + uleb(len(sites)) + sites + bytes([127, 0, 1, 0])
    rest += bytes(-(3 + len(rest)) % 4) + bytes(4)
    assert len(rest) < 128
    data = b"\xff\x9b" + uleb(len(rest)) + rest + bytes(1)
    return data + bytes(-len(data) % 4)


def compare(name):
    rec = refs["comparisons"][name]
    fn = meta["1"]["functions"][name]
    va = int(rec["start"], 16)
    fde = int(rec["frame"]["fde"], 16)
    frame = read(fde, 84)
    pc, length, aug, ptr = struct.unpack_from("<iIBi", frame, 8)
    assert fde + 8 + pc == va and aug == 4 and length == rec["target_bytes"]
    lsda = fde + 17 + ptr
    target = read(va, length)
    code = raw[fn["offset"]:][:fn["size"]]
    old = placed[rec["placed_offset"]:][:len(code)]
    for data, key in [(code, fn["body_sha256"]), (old, rec["placed_sha256"]),
                      (target, rec["target_sha256"])]:
        assert hashlib.sha256(data).hexdigest() == key
    print(name, hex(va), "compiled", len(code), "target", length, "gap", len(code)-length)
    ins = decode(old, va)
    ti = decode(target, va)
    calls = [i for i in ins if i.mnemonic == "call"]
    assert len(calls) == 23

    def anchor(k):
        dest = calls[k].operands[0].imm
        hits = [i for i in ti if i.mnemonic == "call" and i.operands[0].type == CS_OP_IMM
                and i.operands[0].imm == dest]
        assert len(hits) == (5 if k == 3 else 1)
        return hits[3 if k == 3 else 0].address - calls[k].address

    assert len([i for i in ti if i.mnemonic == "call"]) == 23
    print("whole common offsets equal", sum(x == y for x, y in zip(old, target)),
          "/", length, "extra", len(old)-length)
    # Translate four labels. No bytes are taken from the target for the model.
    fourth, position, failure, tail = (0, 0, 0, 0) if baseline else (
        anchor(3), anchor(4), anchor(11), length - len(code))
    print("deltas fourth_drop position tuple_failure end", fourth, position, failure, tail)

    def before(k, count):
        return ins[ins.index(calls[k]) - count].address

    start = before(5, 1)
    stop = end(next(i for i in ins if i.address > calls[8].address and i.mnemonic == "je"))
    cold = before(12, 2)
    intervals = [(start, stop, position), (cold, va+len(code), tail)]
    shifts = [(va, calls[0].address, 0)] + intervals

    def locate(addr):
        delta, = [d for a, b, d in shifts if a <= addr < b]
        return addr + delta

    # Each nonzero pad is derived from the retained object, including the
    # shared catch entry reached from both discontiguous decoding regions.
    catch = end(calls[16]) + tail
    free = end(next(i for i in ins if i.mnemonic == "ud2")) + tail
    payload = end(next(i for i in ins if i.address > calls[20].address and i.mnemonic == "jmp")) + tail
    terminate = calls[22].address + tail
    regions = [(before(0, 1), end(calls[3])+fourth, catch, 3),
               (before(11, 2)+failure, end(calls[11])+failure, catch, 3),
               (before(14, 2)+tail, end(calls[14])+tail, free, 0),
               (calls[18].address+tail, end(calls[18])+tail, payload, 0),
               (before(21, 2)+tail, end(calls[21])+tail, terminate, 1)]
    rows = []
    for a, b, pad, action in regions:
        if rows:
            prev = va + sum(rows[-1][:2])
            rows.append((prev-va, a-prev, 0, 0))
        rows.append((a-va, b-a, pad-va, action))
    prediction = table(rows)
    actual = read(lsda, len(prediction))
    print("LSDA", hex(lsda), rows)
    print("predicted", prediction.hex())
    print("observed ", actual.hex())
    print("LSDA equal", sum(a == b for a, b in zip(prediction, actual)), "/", len(actual))
    if not baseline:
        assert len(prediction) == 68 and prediction == actual
        assert read(lsda-1, len(prediction)) != prediction
        # Verify all transfer sites, including gaps with no landing pad.
        boundaries = {i.address for i in ti} | {va + length}
        for left, span, pad, action in rows:
            assert {va+left, va+left+span, va+pad} <= boundaries
        coverage = []
        for i in ti:
            if i.mnemonic == "call":
                hits = [(p, act) for x, n, p, act in rows if x <= end(i)-1-va < x+n]
                assert len(hits) <= 1
                coverage.append(hits[0] if hits else None)
        print("call order (pad, action), None outside", coverage)
        assert coverage == ([(catch-va, 3)]*4 + [(0, 0)]*7 + [(catch-va, 3)]
                            + [(0, 0)]*2 + [(free-va, 0)] + [(0, 0)]*3
                            + [(payload-va, 0)] + [(0, 0)]*2 + [(terminate-va, 1), None])
        for k in (0, 2, 4, 6, 8):
            bad = rows.copy()
            x, n, pad, action = bad[k]
            bad[k] = (x, n, pad+1, action)
            assert table(bad) != actual
            bad[k] = (x, n, pad, action ^ 1)
            assert table(bad) != actual
        print("rejected shifted LSDA, five shifted pads and five changed actions")
    for a, b, delta in intervals:
        result = bytearray(code[a-va:b-va])
        fields = []
        for r, binding in zip(fn["relocations"], rec["placement"], strict=True):
            off = r["offset"]
            assert off == binding[0]
            if not a <= va+off < b:
                continue
            assert r["kind"] in (2, 4, 9, 23) and r["width"] == 4
            dest = int(binding[2], 16)
            disp = dest + r["addend"] - (0 if r["kind"] == 23 else va+off+delta)
            assert code[off:off+4] == bytes(4)
            assert struct.unpack_from("<i", old, off)[0] == disp + (0 if r["kind"] == 23 else delta)
            fields.append(va+off-a)
            struct.pack_into("<i", result, fields[-1], disp)
        branches = []
        for i in ins:
            if a <= i.address < b and i.group(CS_GRP_JUMP):
                assert i.operands[0].type == CS_OP_IMM
                dst = i.operands[0].imm
                if not a <= dst < b:
                    assert i.imm_size == 4
                    branches.append(i.address-a+i.imm_offset)
                    struct.pack_into("<i", result, branches[-1], locate(dst)-end(i)-delta)
        if baseline:
            assert result == old[a-va:b-va]
        expected = target[a+delta-va:b+delta-va]
        print("source", hex(a-va), hex(b-va), "placement", hex(a+delta), hex(b+delta),
              "RELA", fields, "local", branches)
        print("compiled", result.hex())
        print("target  ", expected.hex())
        print("equal", sum(x == y for x, y in zip(result, expected)), "/", len(result))
        if not baseline:
            assert result == expected
            frozen = old[a-va:b-va]
            print("frozen  ", frozen.hex())
            mismatch = [j for j, (x, y) in enumerate(zip(frozen, expected)) if x != y]
            print("same ranges before relink", len(result)-len(mismatch),
                  "stale byte offsets", mismatch)
            assert mismatch
            assert set(mismatch) <= {f+i for f in fields+branches for i in range(4)}
            print("outside RELA equal before/after",
                  sum(j not in mismatch and all(not f <= j < f+4 for f in fields)
                      for j in range(len(result))), len(result)-4*len(fields))
            for j in fields+branches:
                wrong = result.copy()
                wrong[j] ^= 1
                assert wrong != expected
            assert read(a+delta+1, b-a) != result
            print("rejected", len(fields+branches), "field changes and one shifted range")


for width in ("narrow", "wide"):
    compare(width)

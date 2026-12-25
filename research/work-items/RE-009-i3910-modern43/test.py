"""Compare the production decoder to public Zstandard builds offline."""
import collections
import hashlib
from pathlib import Path
import random
import struct
import subprocess
import sys

if not __debug__:
    raise RuntimeError("Python assertions required")
OUT = Path(sys.argv[1]).resolve()
DATA = Path("research/work-items/RE-009-i3910-zstd43")
stats = collections.Counter()
failures = []
trace = hashlib.sha256()
rng = random.Random(0x1153910)
drv, old, new = [subprocess.Popen([OUT / n], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
                 for n in ("driver", "original", "current")]


def varint(n):
    data = bytearray()
    while n >= 128:
        data.append((n & 127) | 128)
        n >>= 7
    return bytes(data) + bytes([n])


def send(worker, data, *args):
    worker.stdin.write(struct.pack("<"+"I"*len(args), *args))
    worker.stdin.write(data)
    worker.stdin.flush()
    response = worker.stdout.read(8)
    assert len(response) == 8, (worker.args[0].name, len(data), data[:32].hex(), worker.poll())
    status, length = struct.unpack("<II", response)
    value = worker.stdout.read(length)
    assert len(value) == length
    return status, value


def reference(worker, data, bound):
    status, value = send(worker, data, 0, len(data), bound, 0, 0)
    return value if not status else None


def encode(worker, raw, level=3, flags=3, window=0):
    status, result = send(worker, raw, level+10, len(raw), len(raw)*2+8192, flags, window)
    assert not status
    return result


def request(data, limit):
    code, result = send(drv, data, limit, len(data))
    assert code in (0,1,2)
    if code == 0:
        return result
    if code == 1:
        assert not result
        return None
    return struct.unpack("<Q", result)[0]


def brief(answer):
    if not isinstance(answer, bytes):
        return answer
    return len(answer), answer[:20].hex()


def check(group, data, limit, expected, label=""):
    actual = request(data, limit)
    trace.update(struct.pack("<II", len(data), limit) + data)
    trace.update(actual if isinstance(actual, bytes) else repr(actual).encode())
    stats[group] += 1
    if expected != actual:
        if len(failures) < 8:
            print("DIFF", group, label, len(data), data[:55].hex(), brief(expected), brief(actual), flush=True)
        failures.append((group, label))


def unhex(s):
    return b"" if s == "-" else bytes.fromhex(s)


def fixtures():
    expected = (DATA / "expected.txt").read_text().splitlines()
    cases = (DATA / "cases.txt").read_text().splitlines()
    assert [s for s in cases if s.startswith("sst ")] == expected
    for row in expected:
        _, v, tag, frame, _, plain = row.split()
        raw = unhex(plain)
        stored = unhex(frame)
        assert stored[-5] == int(tag)
        check("sst", stored[:-5], len(raw), raw, (v, tag))
        check("sst_limit", stored[:-5], len(raw)-1, len(raw), (v, tag))
    for row in cases:
        fields = row.split()
        if fields[0] == "dictionary":
            assert fields[6] == "codec-error"
            check("dictionary_missing", unhex(fields[3])[:-5], 1<<20, None, fields[1:3])
        if fields[0] != "case":
            continue
        _, label, frame, dictionary, cap, result, _, value, _ = fields
        if dictionary != "-":
            continue
        if label.startswith("legacy"):
            assert result == "ok"
            check("legacy_excluded", unhex(frame), 1<<20, None, label)
            continue
        expected = {"ok": unhex(value), "prefix-error": None, "codec-error": None,
                    "limit": int(cap) if cap != "-" else None}[result]
        check("case_"+result, unhex(frame), 1<<20, expected, label)


def generated():
    for i, length in enumerate([0, 1, 2, 3, 4, 5, 6, 7, 8, 16, 31, 63, 127, 128, 255, 256, 257,
                                512, 1024, 2048, 4096, 8192, 16383, 16384, 65535, 65791, 65792,
                                131071, 131072, 131073, 262145, 1048576]):
        words = (b"SST-index-0|height:2112|asset:3054" * (length//30+1))[:length]
        digit = rng.randbytes(length).translate(bytes(j%11 for j in range(256)))
        hybrid = bytearray(words)
        hybrid[::11] = rng.randbytes(len(hybrid[::11]))
        for j, raw in enumerate([b"z"*length, rng.randbytes(length), words, digit, bytes(hybrid)]):
            assert len(raw) == length
            for k, worker in enumerate([old, new]):
                level = [-5, 1, 3, 6, 12][(i+j) % 5]
                flags = (i+j)%4
                window = [0, 10, 15][(i+j) % 3]
                packed = encode(worker, raw, level, flags, window)
                assert reference(old, packed, length) == reference(new, packed, length) == raw
                label = (i,j,k,length,level,flags,window)
                check("generated", varint(length)+packed, length, raw, label)
                if length:
                    check("short", varint(length-1)+packed, length-1, None, label)


MAGIC = bytes.fromhex("28b52ffd")
HEADER = MAGIC + bytes([0, 0])


def block(mode, raw, last=True, n=None):
    count = len(raw) if n is None else n
    return ((count << 3) | (mode << 1) | int(last)).to_bytes(3, "little") + raw


def backward(fields):
    value = 1
    for width, part in fields:
        assert 0 <= part < (1 << width)
        value = (value << width) | part
    return value.to_bytes((value.bit_length()+7)//8, "little")


def dual(group, raw, cap, label, want=None):
    original = reference(old, raw, cap)
    current = reference(new, raw, cap)
    if original != current:
        different_versions[group] += 1
    if want is not None:
        assert original == want, (group, label, brief(original), brief(want))
    check(group, varint(cap) + raw, cap, original, label)


different_versions = collections.Counter()


def handcrafted():
    size = 1 << 20
    # Capacity policy precedes even a skip-only stream or unknown size.
    skip = bytes.fromhex("502a4d1803000000616263")
    for body, wanted in [(b"", b""), (skip, b""), (HEADER+block(0,b"xyz"), b"xyz")]:
        check("capacity_sentinel", varint(0xffffffff)+body, 0xffffffff, wanted)
        check("capacity_sentinel", varint(0xffffffff)+body, size, 0xffffffff)
    for i in range(16):
        dual("skip", (0x184d2a50+i).to_bytes(4, "little") + skip[4:], 0, i, b"")
    for i in range(256):
        value = bytes([i])
        dual("window", MAGIC+b"\x00"+value+block(0,b"a"), 1, i)
    for descriptor in range(256):
        single = bool(descriptor & 32)
        num_dict = [0,1,2,4][descriptor & 3]
        width = [int(single),2,4,8][descriptor >> 6]
        n = 256 if width == 2 else 6
        fcs = (n-256 if width==2 else (n if width else 0)).to_bytes(width, "little")
        header = MAGIC + bytes([descriptor]) + bytes(int(not single)+num_dict) + fcs
        dual("descriptor", header + block(1,b"q",n=n), n, descriptor)
    for i, flags in enumerate([0xc0, 0xe0]):
        hdr = MAGIC + bytes([flags]) + bytes(1-i) + b"\xff"*8
        dual("sentinel",hdr+block(0,b"xyz"), 3, flags)
    for mode in [0, 1]:
        for n in (0, 1, 1023, 1024, 1025, 131071, 131072, 131073, 524288):
            raw = b"Z"*(n if mode==0 else 1)
            dual("block_limit", HEADER+block(mode,raw,n=n), n, (mode,n))
    for flag in [1,2,3]:
        width = [0,1,2,4][flag]
        data = MAGIC + bytes([flag,0]) + (1).to_bytes(width, "little")+block(0,b"x")
        dual("nonzero_id", data, 1, flag)
    for h in (block(3,b"",n=0), block(1,b"",n=0), block(0,b"",n=2)):
        dual("bad_block",HEADER + h, 8, h.hex())
    # All three RLE sequence tables, then repeat those tables after a raw block.
    def literal(raw):
        return bytes([len(raw) << 3]) + raw
    first = literal(b"XYZ") + bytes([1,0x54,3,0,0,1])
    second = literal(b"ijk") + bytes([1,0xfc,1])
    dual("repeat_offset", HEADER+block(2, first), 6, "ID ambiguous", b"XYZZZZ")
    dual("repeat_table", HEADER+block(2,first,False)+block(0,b"u",False)+block(2,second),
         13, "intervening raw", b"XYZZZZuijkkkk")
    dual("repeat_table", HEADER+block(2, second), 6, "missing")
    dual("repeat_table", HEADER+block(2,first)+HEADER+block(2,second), 12, "new frame")
    for n in range(2):
        for offset in range(1, 8):
            b = offset.bit_length()-1
            payload = literal(b"B"*n) + bytes([1,0x54,n,b,0]) + backward([(b,offset-(1<<b))])
            dual("offset",HEADER+block(0,b"0123456789",False)+block(2,payload), 14, (n,offset))
    for count in (1,2,127,128,255,500,0x7eff,0x7f00,0x7f01,43690):
        seq = (bytes([count]) if count <= 127 else
               (count+0x8000).to_bytes(2,"big") if count < 0x7f00 else
               b"\xff"+(count-0x7f00).to_bytes(2,"little"))
        # Explicit distance one; LL=0, ML=0. Each sequence consumes two extra bits.
        payload = literal(b"")+seq+bytes([0x54,0,2,0])+backward([(2*count,0)])
        dual("seq_count",MAGIC+b"\x00\x40"+block(0,b"Z",False)+block(2,payload),
             1+3*count,count,b"Z"*(1+3*count))
    # Two 1-bit leaves, one explicit and one inferred. Follow with a
    # treeless section, including a four-stream jump table.
    def binary(n, repeated, four):
        def section(k):
            return backward([(1,(i % 2)) for i in range(k)])
        tree = b"" if repeated else b"\x80\x10"
        content = section(n)
        if four:
            m = (n+3)//4
            a = section(m)
            content = len(a).to_bytes(2,"little")*3+a*3+section(n-3*m)
        packed = tree+content
        header = (2+int(repeated)+(4*int(four))+(n<<4)+(len(packed)<<14)).to_bytes(3,"little")
        return header+packed+b"\x00"
    for n in [16, 22, 36, 87, 99]:
        for four in (False,True):
            tree = binary(n,False,four)
            reuse = binary(n,True,four)
            dual("tree",HEADER+block(2,tree,False)+block(2,reuse),n*2,(n,four))
            dual("tree_missing",HEADER+block(2,reuse),n,(n,four))
    for invalid in (b"", b"\0", b"\0\x01", b"\0\0\0", b"\0\1\0\0",
                    b"\0\1\x54\0\0\0\1", b"\0\1\x54\0\x20\0\1"):
        dual("malformed_seq", HEADER+block(2,invalid), 60, invalid.hex())


def finish():
    print("library differences", different_versions)
    for task in (drv, old, new):
        task.stdin.close()
        assert task.wait() == 0
    for key in sorted(stats):
        print(key, stats[key])
    print("count", sum(stats.values()), "differences", len(failures), "transcript SHA256", trace.hexdigest())
    if failures:
        print("differences by group", collections.Counter(key for key, _ in failures))
        raise SystemExit(1)


if __name__ == "__main__":
    fixtures()
    generated()
    handcrafted()
    finish()

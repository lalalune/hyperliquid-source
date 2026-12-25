"""Further edge, mode-coverage and corruption checks for modern streams."""
from collections import Counter
import random
import test as t

rng = random.Random(43_115_43)
details = Counter()
modes = Counter()
types = ["default", "rle", "fse", "repeat"]
limits = []
letters = ["raw", "rle", "huffman", "reuse"]
blocks = Counter()


def inspect(data):
    # Count features in native encoder outputs independently of Rust.
    assert data[:4] == t.MAGIC
    flags = data[4]
    single = bool(flags & 32)
    pointer = (5 + int(not single) + [0,1,2,4][flags & 3]
               + [int(single),2,4,8][flags >> 6])
    while True:
        h = int.from_bytes(data[pointer:pointer+3], "little")
        pointer += 3
        kind = (h >> 1) & 3
        n = 1 if kind == 1 else h >> 3
        blocks[["raw", "rle", "compressed"][kind]] += 1
        block = data[pointer:pointer+n]
        pointer += n
        if kind == 2:
            literal = block[0] & 3
            form = (block[0] >> 2) & 3
            details[letters[literal]] += 1
            if literal < 2:
                size = [1,2,1,3][form]
                lit = int.from_bytes(block[:size], "little") >> (3 if size == 1 else 4)
                offset = size + (1 if literal else lit)
            else:
                width = [10,10,14,18][form]
                size = (2 * width + 4) // 8
                encoded = int.from_bytes(block[:size], "little") >> (width+4)
                offset = size + encoded
                details["four" if form else "one"] += 1
                if literal == 2:
                    details["weight-raw" if block[size] >= 128 else "weight-fse"] += 1
            first = block[offset]
            if first:
                seq = 1 if first < 128 else (2 if first < 255 else 3)
                modes["counts-" + str(seq)] += 1
                descriptor = block[offset+seq]
                for shift,name in [(6,"LL"), (4,"OF"), (2,"ML")]:
                    modes[name + "-" + types[(descriptor >> shift) & 3]] += 1
            else:
                modes["literal-only"] += 1
        if h & 1:
            assert pointer + (4 if flags & 4 else 0) == len(data)
            return


def boundaries():
    # Observe the pinned one-shot behavior separately from format validity.
    for code, width, n in [(42,5,99), (46,10,1027), (52,16,65539)]:
        for descriptor in (0,64):
            for count in (1,2,5):
                stream = t.backward([(width+2,0)]*count)
                seq = b"\0" + bytes([count,0x54,0,2,code]) + stream
                raw = t.MAGIC + bytes([0,descriptor])+t.block(0,b"Z",False)+t.block(2,seq)
                t.dual("seq_bound", raw, n*count+1, (code, descriptor, count))
    # A 1 KiB window. Probe both boundaries involved in the 1.5.6 literal placement.
    for extra in [0, 29, 30, 61, 62]:
        for space in [0, 32, 64, 65, 96]:
            seq = b"\0\1\x54\0\2\x2e"+t.backward([(2,0),(10,extra)])
            frame = t.HEADER+t.block(0,b"Q",False)+t.block(2,seq)
            t.dual("staging", frame, 1+1024+space, (extra, space))
    for n in [127, 128, 129, 140, 256, 257]:
        # A long sequence tail lets raw literals refer directly to their input.
        seq = b"\0" + ((n+0x8000).to_bytes(2,"big") if n >= 128 else bytes([n]))
        seq += bytes([0x54,0,2,8])+t.backward([(2*n,0)])
        frame = t.HEADER+t.block(0,b"Q",False)+t.block(2,seq)
        t.dual("direct_literals", frame, 1+n*11, n)
    for fcs in [1, 256, 65539, (1<<32)-1, 1<<40, (1<<64)-2, (1<<64)-1]:
        frame = t.MAGIC + b"\xe0" + fcs.to_bytes(8,"little") + t.block(0,b"x")
        t.dual("long_fcs", frame, 1, fcs)


def generated():
    for i in range(220):
        length = rng.choice([17, 31, 159, 638, 5000, 9151, 31942, 65473, 190000, 280000])
        alphabet = rng.choice([2, 3, 4, 5, 8, 15, 26, 42, 67, 194, 251])
        symbol = rng.randrange(256 - alphabet + 1)
        raw = rng.randbytes(length).translate(bytes(symbol + k%alphabet for k in range(256)))
        if i % 4 == 0:
            pattern = raw[:min(619, length//5)] + b"!!"
            raw = (pattern * (length//len(pattern)+1))[:length]
        elif i % 4 == 1:
            raw = bytearray(raw)
            for j in range(0, length - 43, 64):
                raw[j:j+43] = b"A" * 43
            raw = bytes(raw)
        elif i % 4 == 2:
            m = length//7
            raw = raw[:m*4] + raw[:m*3]
        for lib in [t.old,t.new]:
            level = rng.choice([-5,1,2,3,4,9,12,17])
            flags = rng.randrange(4)
            window = rng.choice([0,10,12,16,17,18])
            data = t.encode(lib,raw,level,flags,window)
            inspect(data)
            t.dual("diverse",data,len(raw)+rng.randrange(512),i,raw)


def damage(compare=t.dual):
    examples = [
        t.encode(t.old, b"xyz" * 1500, flags=3),
        t.encode(t.old, b"xZ" + b"X" * 11 + b"?"*13, flags=1),
        t.encode(t.new, rng.randbytes(711).translate(bytes(i%13 for i in range(256))), flags=0),
        t.encode(t.old, b"".join((b"seed:"+bytes([i,42])) * 9 for i in range(20)), flags=3),
    ]
    for index, data in enumerate(examples):
        for n in range(1, len(data)):
            compare("truncate", data[:n], 8192, (index,n))
        for n in range(8*len(data)):
            mutant = bytearray(data)
            mutant[n//8] ^= 1 << (n%8)
            compare("flip", bytes(mutant), 8192, (index,n))
    for n in range(1500):
        payload = rng.randbytes(rng.randrange(2,110))
        compare("bad_payload", t.HEADER+t.block(2,payload), 1024, n)


if __name__ == "__main__":
    boundaries()
    generated()
    damage()
    for key, counter in [("block",blocks),("literals",details),("sequences",modes)]:
        print(key, dict(sorted(counter.items())))
    t.finish()

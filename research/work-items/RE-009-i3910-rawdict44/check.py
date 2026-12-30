"""Offline differential on dictionary contents supplied to the data-block codec."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
import random
from struct import pack, unpack
from subprocess import PIPE, Popen
import sys

if not __debug__:
    raise SystemExit("Assertions required")
work = Path(sys.argv[1]).resolve()
items = Path("research/work-items")
zstd = items/"RE-009-i3910-zstd43"
sst = items/"RE-009-i3910-dicttable44"
rust = Popen([work/"driver", "--dictionary"], stdin=PIPE, stdout=PIPE)
old, new = [Popen([work/name], stdin=PIPE, stdout=PIPE, stderr=PIPE) for name in ("old", "new")]
for process, version in ((old, "1.5.6"), (new, "1.6.0")):
    banner = process.stderr.readline().decode().strip()
    assert banner == "one-shot Zstandard " + version
    print(banner)
trace = sha256()
counts = Counter()
failures = []
unassigned = object()
magic = bytes.fromhex("28b52ffd")
header = magic + bytes(2)
skip = bytes.fromhex("502a4d1803000000010203")
trained = bytes.fromhex("37a430ec01020304")


def call(p, data, dictionary, *fields):
    h = pack("<"+"I"*len(fields), *fields)
    p.stdin.write(h)
    p.stdin.write(data)
    p.stdin.write(dictionary)
    p.stdin.flush()
    status, n = unpack("<II", p.stdout.read(8))
    result = p.stdout.read(n)
    assert len(result) == n
    if p is rust:
        trace.update(h + data + dictionary + pack("<II", status, n) + result)
    return status, result


def check(key, data, dictionary, limit, expected, label=""):
    status, result = call(rust, data, dictionary, limit, len(data), len(dictionary))
    assert status in (0, 1, 2, 3)
    actual = (result, None, int.from_bytes(result, "little"), "unsupported")[status]
    counts[key] += 1
    if actual != expected:
        if len(failures) < 12:
            def brief(x):
                return (len(x), x[:16].hex()) if isinstance(x, bytes) else x
            print("DIFF", key, label, data[:40].hex(), len(dictionary), brief(expected), brief(actual))
        failures.append(key)
    return actual


def native(p, raw, dictionary, bound):
    code, result = call(p, raw, dictionary, len(raw), bound, len(dictionary), 0, 0, 0)
    return result if code == 0 else None


def encode(p, plain, dictionary, level, flags, window):
    code, result = call(p, plain, dictionary, len(plain), len(plain)*2+4096,
                        len(dictionary), level+10, flags, window)
    assert code == 0
    return result


def vi(n):
    return bytes([n]) if n < 128 else bytes([128 | (n & 127)]) + vi(n >> 7)


def dual(key, raw, dictionary, capacity, want=unassigned, label=""):
    a = native(old, raw, dictionary, capacity)
    b = native(new, raw, dictionary, capacity)
    assert a == b, (key, label, "native disagreement")
    if want is not unassigned:
        assert a == want, (key, label, "oracle disagreement", a, want)
    return check(key, vi(capacity)+raw, dictionary, capacity, a, label)


def block(kind, payload, last=True):
    return ((len(payload)<<3) | (kind<<1) | int(last)).to_bytes(3,"little") + payload


def match(distance, length=3, literal=b"", repeat=None, last=True, reuse=False):
    # Three RLE sequence tables allow one explicit, independently chosen match.
    code = distance+3 if repeat is None else repeat
    assert 3 <= length <= 34 and len(literal) < 16 and code > 0
    log = code.bit_length()-1
    bits = code.to_bytes((log+8)//8, "little")
    modes = [0xfc] if reuse else [0x54, len(literal), log, length-3]
    return block(2, bytes([len(literal)<<3]) + literal + bytes([1,*modes]) + bits, last)


def expected(history, distance, length):
    if len(history) < distance:
        return None
    return (history[-distance:]*(1+length//distance))[:length]


def lengths():
    for n in range(9):
        dictionary = b"abcdefgh"[:n]
        for distance in range(1,10):
            for length in (3,19):
                want = expected(dictionary, distance, length)
                dual("short-offset", header+match(distance, length), dictionary, length, want,
                     (n,distance,length))
        if n:
            if n < 8:
                dual("short-magic", header+match(n), trained[:n], 3, expected(trained[:n],n,3))
            print("short", n, "first byte offset", n, "decoded",
                  native(old, header+match(n), dictionary, 3).hex())


def finish():
    for task in (rust, old, new):
        task.stdin.close()
        assert task.wait() == 0
    for key, n in sorted(counts.items()):
        print(key, n)
    print("count", sum(counts.values()), "differences", len(failures), "transcript SHA256", trace.hexdigest())
    if failures:
        print("by group", Counter(failures))
        raise SystemExit(1)



def unhex(s):
    return b"" if s == "-" else bytes.fromhex(s)


def fixtures():
    # Use exactly the data block bytes specified by the prior table handles.
    for name in ("fixtures", "special", "negative"):
        for line in (sst/(name+".txt")).read_text(encoding="utf-8").splitlines():
            mode, version, tag, offset, size, file, plain, dictionary = line.split()
            if tag not in ("7", "64"):
                continue
            raw, history, plain = map(unhex, (file,dictionary,plain))
            start, n = int(offset), int(size)
            assert raw[start+n] == int(tag)
            data = raw[start:start+n]
            assert data.startswith(vi(len(plain))+magic)
            frame = data[len(vi(len(plain))):]
            label = (version,tag,len(history),mode)
            if name == "negative":
                # These controls exercise the inner codec in isolation. A full
                # reader must apply table checks even when the codec succeeds.
                if mode not in ("dict-byte","dict-replaced"):
                    continue
                corrupt = bytearray(history)
                if mode == "dict-byte":
                    corrupt[31] ^= 1
                else:
                    corrupt[:] = b"!"*len(corrupt)
                assert corrupt in raw and history not in raw
                value = dual("table-"+mode, frame, bytes(corrupt), len(plain), label=label)
                assert isinstance(value, bytes)
                print("changed", version, tag, mode, "same", value==plain, sha256(value).hexdigest())
                if mode == "dict-replaced":
                    assert value != plain
                continue
            assert not history or history in raw
            dual("table-"+name, frame, history, len(plain), plain, label)
            check("table-bound", data, history, len(plain)-1, len(plain), label)
            if history:
                dual("table-missing", frame, b"", len(plain), None, label)
                wrong = dual("table-wrong", frame, b"!"*len(history), len(plain), label=label)
                assert isinstance(wrong, bytes) and wrong != plain
    for line in (zstd/"cases.txt").read_text(encoding="utf-8").splitlines():
        fields = line.split()
        if fields[0] == "dictionary":
            _, version, tag, stored, _, dictionary, status, _, _ = fields
            assert status == "codec-error"
            data = unhex(stored)[:-5]
            cap = (data[0]&127)+(data[1]<<7)
            assert data.startswith(vi(cap)+magic)
            raw = data[len(vi(cap)):]
            result = dual("zstd43-table", raw, unhex(dictionary), cap, label=(version,tag))
            assert result is not None and len(result) == cap
            dual("zstd43-missing", raw, b"", cap, None)
        elif fields[0]=="case" and fields[1].startswith(("raw-dict","trained")):
            _, name, stored, hist, size, status, _, plain, _ = fields
            data, history = unhex(stored), unhex(hist)
            cap = int(size)
            assert data.startswith(vi(cap)+magic)
            frame = data[len(vi(cap)):]
            want = unhex(plain) if status=="ok" else None
            if name.startswith("trained") and history:
                assert native(old,frame,history,cap) == native(new,frame,history,cap) == want
                check("trained-excluded", data, history, cap, "unsupported", name)
            else:
                dual("zstd43-case", frame, history, cap, want, name)


def constructed():
    # Exercise both ends of the dictionary and transitions into self-overlap.
    history = b"dictionary/"
    for prefix in (b"", b"a", b"a"*5, b"abcdef"*50):
        initial = (block(0,prefix,False) if prefix else b"")
        for run in (b"", b"b", b"ABCDEFG", b"1234567890abcde"):
            prior = prefix + run
            for length in (3,6,9,13,34):
                for distance in sorted({1,2,len(prior)+1,len(prior)+len(history)-1,
                                        len(prior)+len(history),len(prior)+len(history)+1}):
                    tail = expected(history+prior,distance,length)
                    want = prior+tail if tail is not None else None
                    frame = header+initial+match(distance,length,run)
                    dual("boundary", frame, history, len(prior)+length, want,
                         (len(prefix),len(run),length,distance))
    for run in (b"",b"j"):
        for repeat in (1,2,3):
            d = (1,4,8)[repeat-1] if run else (4,8,0)[repeat-1]
            answer = run+expected(history+run,d,8) if d else None
            dual("initial-repeat",header+match(0,8,run,repeat),history,len(run)+8,answer)
    for distance in (1,4,7,10,11):
        first = match(distance,6,last=False)
        prior = expected(history,distance,6)
        again = expected(history+prior,distance,6)
        dual("reused-tables",header+first+match(distance,6,reuse=True),history,12,prior+again)
        for run in (b"",b"q"):
            for repeat in (1,2,3):
                d = (distance,1,4)[repeat-1] if run else (1,4,distance-1)[repeat-1]
                frame = header+first+match(0,7,run,repeat)
                want = prior+run+expected(history+prior+run,d,7) if d else None
                dual("updated-repeat",frame,history,13+len(run),want,(distance,run,repeat))
    for distance in (1,2,4,7,11,12,13,17,255,(1<<31)-3,(1<<32)-4):
        for left in (b"",b"a",b"uvwxyz",b"a"*131072):
            a = magic+bytes([0,56])+block(0,left)
            b = header+match(distance)
            want = left+expected(history,distance,3) if distance<=len(history) else None
            dual("frame-reset",a+skip+b,history,len(left)+3,want,(distance,len(left)))
    # Earlier control used a 1 KiB window with a 128 KiB raw block.
    # Modern43 documents the corresponding version split. Keep both paths.
    large = b"a"*131072
    oversized = header+block(0,large)+skip+header+match(1)
    assert native(old,oversized,history,len(large)+3) == large+b"///"
    assert native(new,oversized,history,len(large)+3) is None
    check("version-split",vi(len(large)+3)+oversized,history,len(large)+3,large+b"///")
    for width,flag in ((1,1),(2,2),(4,3)):
        for value in (0,1,(1<<(8*width))-1):
            data = magic+bytes([flag,0])+value.to_bytes(width,"little")+match(1)
            dual("id",data,history,3,None if value else b"///",(width,value))
    for payload in (b"", skip, skip*2):
        dual("skip-trained",payload,trained,0,b"")
    for d in (trained, trained+b"xxx"):
        data = header+block(0,b"xx")
        assert native(old,data,d,2) is native(new,data,d,2) is None
        check("unsupported",vi(2)+data,d,2,"unsupported")
        check("capacity-first",vi(2)+data,d,1,2)
        check("prefix-first",bytes([128])*5,d,2,None)



def generated():
    rng = random.Random(0x115391044)
    used, unsignaled, rejected = 0, 0, 0
    sizes = [8,13,31,32,63,127,128,160,256,512,1023,1024,1096,4095,16384,131072,262145]
    for index in range(119):
        n = sizes[index%len(sizes)]
        history = rng.randbytes(n)
        assert history[:4] != trained[:4]
        seed = history[-min(n,8192):]
        mutation = seed[:37]+b"other"+seed[33:]
        source = [seed, seed+seed, history[:128]+seed[-68:], seed+b"x"+seed[:155],
                  mutation*8, (seed[:208]+b"/height/asset")*595, seed[-230:]*1172][index//len(sizes)]
        flags = (index//2) % 4
        level = [-4,1,3,5,9,17][index%6]
        window = [0,10,15,17,19][index%5]
        for codec in (old,new):
            raw = encode(codec,source,history,level,flags,window)
            label = (index,level,flags,window,len(source),len(history))
            assert raw.startswith(magic)
            dual("generated",raw,history,len(source),source,label)
            dual("short-cap",raw,history,len(source)-1,None,label)
            dual("spare-cap",raw,history,len(source)+1024,source,label)
            dual("multiple",raw+skip+raw,history,len(source)*2,source*2,label)
            dual("truncate",raw[:-1],history,len(source),None,label)
            if flags & 1:
                dual("checksum",raw[:-1]+bytes([raw[-1]^1]),history,len(source),None,label)
            absent = dual("missing",raw,b"",len(source),label=label)
            swapped = dual("substitute",raw,b"!"*n,len(source),label=label)
            if absent is None:
                used += 1
                if swapped is None:
                    rejected += 1
                    assert flags & 1
                else:
                    unsignaled += 1
                    assert not flags & 1 and swapped != source
            else:
                assert absent == source == swapped
    print("dictionary required",used,"wrong history rejected",rejected,
          "wrong result accepted",unsignaled)
    assert used > 50 and rejected > 20 and unsignaled > 20


def long_offsets():
    # Check borrowed dictionary ends before and after producing a full block.
    history = bytes(range(253))*1100
    for preceding in (b"",b"xy"*64,b"abcd"*32768):
        near = len(preceding)
        for pos in [1,8,9,16,31,127,128,1024,16384,65536,1<<17,1<<18,len(history),len(history)+1]:
            first = block(0,preceding,False) if preceding else b""
            raw = magic+bytes([0,56])+first+match(near+pos,34)
            tail = expected(history+preceding,near+pos,34)
            want = preceding+tail if tail is not None else None
            dual("long-distance",raw,history,near+34,want,(near,pos))
    # A large advertised capacity must not be eagerly allocated.
    check("large-cap",vi(0xffffffff)+header+match(1),history,0xffffffff,
          bytes([history[-1]])*3)
    check("large-limit",vi(0xffffffff)+header+match(1),history,3,0xffffffff)


def encoded_history():
    # Version 5, tag 7 synthetic table. The dictionary region (80,128)
    # and the independent inner frame are pinned by dicttable44.
    row = (sst/"encoded.txt").read_text(encoding="utf-8").split()
    assert row[:5] == ["encoded", "5", "7", "0", "52"]
    file, plain, history = map(unhex,row[5:])
    payload = file[80:208]
    assert payload.startswith(vi(128)+magic) and file[208] == 7 and len(history)==128
    assert file.startswith(vi(len(plain))+magic) and file[52]==7
    decoded = dual("encoded-history",payload[2:],b"",128,history)
    raw = file[len(vi(len(plain))):52]
    dual("encoded-data",raw,decoded,len(plain),plain)
    opaque = dual("opaque-history",raw,payload,len(plain))
    assert opaque is not None and opaque != plain
    print("encoded history decoded", sha256(decoded).hexdigest(),
          "opaque source produces", sha256(opaque).hexdigest())


if __name__ == "__main__":
    lengths()
    fixtures()
    constructed()
    generated()
    long_offsets()
    encoded_history()
    finish()

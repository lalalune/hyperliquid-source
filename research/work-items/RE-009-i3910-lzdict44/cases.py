"""Build deterministic decoder inputs from the two table packets and independent data."""
from collections import Counter
from functools import lru_cache
from hashlib import sha256
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = Path("research/work-items")
TABLE = ROOT / "RE-009-i3910-dicttable44/fixtures.txt"
OLD = ROOT / "RE-009-i3910-blocks41/expected.txt"


def require(ok, label):
    if not ok:
        raise ValueError(label)


def digest(data):
    return sha256(data).hexdigest()


def encode(data):
    return data.hex() or "-"


def decode(text):
    return b"" if text == "-" else bytes.fromhex(text)


def header(v, n):
    if v < 2:
        return n.to_bytes(4, "little") + bytes.fromhex("205184fa")
    ans = bytearray()
    while n > 127:
        ans.append(128 | (n & 127))
        n >>= 7
    return bytes(ans) + bytes([n])


@lru_cache(None)
def history(n):
    x = 726
    result = bytearray()
    for _ in range(n):
        x = (1664525*x + 1013904223) & 0xffffffff
        result.append(x >> 24)
    return bytes(result)


def native_streams():
    lines = (HERE / "streams.txt").read_text().splitlines()
    require(len(lines) == 14, "native stream count")
    for row in lines:
        tag, n, compressed, plain = row.split()
        d = history(int(n))
        raw = decode(plain)
        require(d[-89:]*3 + b"complete" == raw, "compressor input")
        yield int(tag), d, decode(compressed), raw


def body(literals, distance, length, final=b"finalEND"):
    require(0 <= len(literals) < 15 and 4 <= length and 0 <= len(final) < 15, "short literals")
    extra = length-4
    token = bytes([(len(literals)<<4) | min(15, extra)])
    extension = b""
    if extra >= 15:
        count, last = divmod(extra-15, 255)
        extension = b"\xff"*count + bytes([last])
    return token+literals+distance.to_bytes(2,"little")+extension+bytes([len(final)<<4])+final


def synthetic():
    # Expected strings follow the LZ4 history model, computed separately
    # from either decoder. Literal tails are deliberately distinct.
    for name, d, lit, offset, n in [
            ("history-only", b"xyzabcdefghijkl", b"", 11, 7),
            ("ends-at-zero", b"abcdefghi", b"", 9, 9),
            ("crosses-into-prior", b"dic", b"ABCDE", 8, 6),
            ("crosses-then-repeats", b"dic", b"ABCDE", 8, 42),
            ("single-byte-run", b"Z", b"", 1, 600),
            ("local-wins", b"abcdefgh", b"WX", 2, 112),
            ("offset-at-total", b"abcdefgh", b"123", 11, 28),
            ("long-extension", b"0123456789", b"q", 6, 556),
            ("distance-max-65535", history(65535), b"", 65535, 72),
            ("distance-max-65536", history(65536), b"", 65535, 72),
            ("distance-max-65537", history(65537), b"", 65535, 72),
            ("distance-max-131075", history(131075), b"", 65535, 72),
            ("distance-max-shift", history(65536), b"abc", 65535, 64),
            ("distance-exact-short", history(65534), b"A", 65535, 64)]:
        pool = (d+lit)[-offset:]
        expected = lit + (pool * ((n+offset-1)//offset))[:n] + b"finalEND"
        yield name, d, body(lit, offset, n), len(expected), expected
    # One match starts in history, the second crosses from a different
    # history position into the bytes produced by the first match.
    two = bytes([0,8,0, 8,6,0, 0x80]) + b"last----"
    yield "two-matches", b"abcdefgh", two, 24, b"abcdghabcdghabcdlast----"
    # A longer dictionary with a different prefix but identical reachable tail.
    tail = history(65535)
    for n in (1, 17):
        yield "ignored-prefix-"+str(n), b"x"*n+tail, body(b"",65535,64), 72, tail[:64]+b"finalEND"
    yield "partial-capacity", b"abcd", body(b"",4,9), 32, b"abcdabcdafinalEND"
    yield "empty", b"abcd", b"\x00", 0, b""
    yield "literal-only", b"abcd", b"\x30xyz", 3, b"xyz"
    for name, d, raw, cap in [
            ("no-history", b"", body(b"",2,6), 14),
            ("history-short", b"abc", body(b"",4,8), 16),
            ("max-history-short", history(65534), body(b"",65535,64), 72),
            ("before-history", b"abc", body(b"de",6,10), 20),
            ("truncated-distance", b"abc", b"\x04\x02", 20),
            ("short-final", b"abcd", body(b"",4,8,b"abcd"), 12),
            ("late-match", b"abcd", body(b"",4,6,b"abcde"), 11),
            ("capacity-short", b"abcd", body(b"",4,10), 17),
            ("excess-match", b"abcd", body(b"",4,300), 100),
            ("missing-token", b"abcd", b"", 10),
            ("zero-capacity", b"abcd", b"\x10x", 0),
            ("unterminated-length", b"abc", b"\x0f\x01\x00"+b"\xff"*7, 4096),
            ("unterminated-literal", b"abc", b"\xf0\xff\xff", 4096)]:
        yield name, d, raw, cap, None


def cases():
    require(digest(OLD.read_bytes()) == "5277e3f15ff1ce1e9c7decb25cb0781692add0ef0be2103edfacdffb1239c400",
            "blocks41 originals")
    for line in OLD.read_text().splitlines():
        parts = line.split()
        if parts[0] == "sst":
            _, version, tag, frame, _, logical = parts
            yield "previous-table", int(version), int(tag), b"", decode(frame)[:-5], decode(logical)
        else:
            _, name, version, frame, result = parts
            answer = None if result == "reject" else bytes.fromhex(result.removeprefix("ok:"))
            yield "previous-"+name, int(version), 4, b"", decode(frame), answer
    tables = set()
    for line in TABLE.read_text().splitlines():
        kind, version, tag, start, size, table, logical, dictionary = line.split()
        if tag not in ("4", "5"):
            continue
        v, t, i, n = map(int,(version,tag,start,size))
        d, data, plain = map(decode,(dictionary,table,logical))
        frame = data[i:i+n]
        require(kind == "sst" and data[i+n] == t and d == plain[:len(d)], "fixture identity")
        tables.add((v,t,len(d)))
        yield "table-history" if d else "table-empty", v, t, d, frame, plain
        if d:
            yield "table-removed", v, t, b"", frame, None
            yield "table-replaced", v, t, b"!"*len(d), frame, ("different", plain)
    require(tables == {(v,t,n) for v in range(6) for t in (4,5) for n in (0,128)}, "table coverage")
    for t, d, block, plain in native_streams():
        for v in range(6):
            framed = header(v,len(plain))+block
            yield "native-"+str(len(d)), v, t, d, framed, plain
            yield "native-removed-"+str(len(d)), v, t, b"", framed, None
    for name,d,block,size,plain in synthetic():
        for v in range(6):
            for t in (4,5):
                yield name, v, t, d, header(v,size)+block, plain
    for v in range(6):
        for t in (4,5):
            yield "bad-header", v, t, b"AB", (b"\x80"*7 if v<2 else b"\x80"*5+b"\x00"), None
            if v >= 2:
                yield "fifth-byte", v, t, b"AB", b"\x90\x80\x80\x80\x10"+body(b"",2,8), b"AB"*4+b"finalEND"


def lines():
    for i, (name,v,t,d,frame,plain) in enumerate(cases()):
        yield f"{i:04d}-{name}", v,t,d,frame,plain


def write(out):
    with (out/"inputs").open("w") as f:
        for key,v,t,d,frame,_ in lines():
            print(key,v,t,encode(d),encode(frame),file=f)
    real = "".join(f"{t} {len(d)} {encode(d)} {encode(frame)} {encode(plain)}\n"
                   for t,d,frame,plain in native_streams()).encode()
    for release in ("pinned","current"):
        require((out/(release+".streams")).read_bytes() == real, release+" generated streams")
    print("native compressed corpus", digest(real))


def run(out):
    write(out)
    import subprocess
    for program in ("pinned", "current", "rust"):
        with (out/"inputs").open("rb") as inputs, (out/(program+".raw")).open("wb") as results:
            subprocess.run([str(out.resolve()/program)], stdin=inputs, stdout=results, check=True)
    reports = []
    for program in ("pinned", "current", "rust"):
        data = (out/(program+".raw")).read_bytes()
        reports.append(data.decode().splitlines())
        print(program, len(data), digest(data))
    summary = Counter()
    logs = ["case\tversion\ttag\tdict_bytes\tframe_bytes\tloads\truns\tcapacity\tpinned_return\tcurrent_return\tframe_sha256\tlogical_sha256"]
    for item,x,y,z in zip(lines(), *reports, strict=True):
        key,v,t,d,frame,expected = item
        a,b,c = (row.split() for row in (x,y,z))
        require(key == a[0] == b[0] == c[0], "result order")
        require(a[1:5] == b[1:5] and a[1] == c[1], "decoder difference "+key)
        require(int(a[2]) == int(bool(d))*int(a[3]), "history call count")
        if a[1] == "reject":
            require(expected is None, "unexpected reject "+key)
            result = "reject"
            summary["reject"] += 1
        else:
            output = decode(a[1])
            require(len(output) == int(a[5]) == int(b[5]), "returned length "+key)
            if isinstance(expected, tuple):
                require(expected[0] == "different" and output != expected[1], "replacement "+key)
                summary["different"] += 1
            else:
                require(output == expected, "unexpected output "+key)
                summary["exact"] += 1
            result = digest(output)
        summary["loads"] += int(a[2])
        summary["runs"] += int(a[3])
        logs.append("\t".join(map(str,(key,v,t,len(d),len(frame),*a[2:],b[5],digest(frame),result))))
    (out/"observations.tsv").write_text("\n".join(logs)+"\n")
    print("PASS",len(logs)-1,dict(summary))


if __name__ == "__main__":
    run(Path(sys.argv[1]))

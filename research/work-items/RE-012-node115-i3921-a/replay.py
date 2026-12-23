# SPDX-License-Identifier: MIT
import json
import runpy
import struct
import subprocess as sp
from pathlib import Path

P = Path(__file__).resolve().parent
W = Path("work/i3921-a")
W.mkdir(exist_ok=True)
R = runpy.run_path(str(P.parent / "RE-015-i3921-info-reply-bytes-115/verify.py"))
X = R["X"]
img = X.load_image()
assert __debug__ and X.SHA256 == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BASE = X.HEAP_BASE + 0x200000
N = 1 << 63


def key(k):
    return bytes(18) + k.to_bytes(2, "big")


def fixture(user, records):
    data = bytearray(0x3000 + len(records) * 0x510)
    def alloc(size):
        addr = len(data)
        data.extend(bytes((size + 7) & ~7))
        return addr

    def words(off, *values):
        struct.pack_into("<" + "Q"*len(values), data, off, *values)

    def tree(rows, height):
        node = alloc(0x160 if height else 0x100)
        if height:
            mid = len(rows)//2
            left = tree(rows[:mid], 0)
            right = tree(rows[mid+1:], 0)
            words(node+0x100, left, right)
            rows = rows[mid:mid+1]
        assert len(rows) <= 11
        struct.pack_into("<H", data, node+0xe6, len(rows))
        for i, (k, pair) in enumerate(rows):
            start = node+8+i*20
            data[start:start+20] = key(k)
            struct.pack_into("BB", data, node+0xe8+i*2, *pair)
        return BASE+node

    data[:20] = key(user)
    words(0xb00, BASE+0x1000)
    words(0x2338, BASE+0x3000, len(records))
    for i, (name, shape, rows) in enumerate(records):
        d = 0x3000 + i*0x510
        if shape == "skip":
            words(d+0x378, N)
            continue
        raw = name.encode()
        h = alloc(24+len(raw))
        words(h, len(raw), BASE+h+24, len(raw))
        data[h+24:h+24+len(raw)] = raw
        words(d+0x4a0, BASE+h)
        if shape == "absent":
            words(d+0x408, N+1)
        elif shape == "tree":
            height = int(len(rows)>11)
            words(d+0x408, N, tree(rows, height) if rows else 0, height, len(rows))
        else:
            cap, head = shape
            ptr = alloc(22*cap)
            words(d+0x408, cap, BASE+ptr, head, len(rows))
            for j, (k, pair) in enumerate(rows):
                start = ptr+22*((head+j)%cap)
                data[start:start+22] = key(k)+bytes(pair)
    return data


def compare(m):
    a, b, n = (m.regs[i] for i in (X.RDI, X.RSI, X.RDX))
    x, y = (m.memory.bytes_at(i, n) if n else b"" for i in (a, b))
    m.regs[X.RAX] = ((x > y) - (x < y)) & 0xffffffff


def oracle(data, patches=None):
    m, heap = R["machine"](img, patches)
    mem = m.memory
    for slot in (0x64dfb50, 0x64df9f8):
        mem.statics[slot] = slot
        m.slots[slot] = compare
    mem.put_bytes(BASE, data)
    # Resume the boxed service arm. Only substitute the timing/lock wrapper.
    service = X.HEAP_BASE + 0x1000
    outer = heap.take(64)
    mem.put_bytes(service, bytes(0x200))
    mem.write(service+0xb3, 1, 55)
    mem.write(service+0xd0, 8, outer)
    mem.write(service+0xd8, 8, 0x6442f90)
    mem.put_bytes(outer, bytes(64))
    mem.write(outer+0x20, 8, service+0x100)
    mem.write(service+0x100, 8, BASE-16)
    mem.copy(outer+0x28, BASE, 20)

    def query(q):
        dst, ctx = q.regs[X.RDI], q.regs[X.RDX]
        saved = q.regs.copy()
        frame = saved[X.RSP] - 0x208
        q.regs[X.R14] = mem.read(ctx, 8)
        q.regs[X.R13] = ctx+16
        assert mem.bytes_at(ctx+16, 20) == data[:20]
        q.regs[X.RSP] = frame
        pc = 0x2a53d29
        for _ in range(200000):
            if pc == 0x2a53d63:
                break
            q.seen.add(pc)
            pc = q.step(X.decode(q.read_code, pc))
        else:
            raise AssertionError("query did not return")
        assert q.regs[X.RSP] == frame
        mem.copy(dst, frame+0x40, 32)
        q.regs = saved
        q.regs[X.RAX] = dst

    m.real = m.real - {0x29b09f0}
    m.calls[0x29b09f0] = query
    reply, out = R["REPLY"], R["OUT"]
    assert m.run(0x29738e0, {X.RDI: reply, X.RSI: service, X.RDX: 0}) == reply
    assert mem.read(reply, 8) == 56 and mem.read(service+0xb3, 1) == 1
    assert outer not in heap.live
    payload = set(heap.live)
    assert m.run(R["SELECTOR"], {X.RDI: out, X.RSI: reply}) == out
    assert not payload.intersection(heap.live)
    def field(off):
        return mem.read(out+R[off], 8)
    assert mem.read(out+R["STATUS"], 2) == 200
    body = mem.bytes_at(field("BODY_PTR"), field("BODY_LEN"))
    return body, m.seen


rows = [(i*50, [(1,0),(0,1),(2,165),(1,1),(0,0)][i%5]) for i in range(13)]
mixed = [("z", (9,6), rows[:7]), ("", "tree", rows), ("a", "tree", rows[:6])]


def rust(data):
    return sp.check_output([W/"star"], input=data)


def cases():
    yield "no-dex", fixture(0, [])
    yield "no-map", fixture(0, [("", "skip", []), ("x", "absent", []),
                                 ("y", "tree", []), ("z", (0,0), [])])
    for k in [0, 1, 50, 100, 149, 150, 200, 250, 299, 300, 301, 350, 550, 600, 65535]:
        yield f"mixed-{k}", fixture(k, mixed)
    for k in (0, 255, 256, 65535):
        yield f"full-{k}", fixture(k, [("é\n\"", (3,2), [(0,(0,0)),(256,(0,1)),(65535,(1,0))])])
    yield "duplicate", fixture(0, [("b","tree",rows),("a","tree",rows),("b",(1,0),[(0,(2,19))])])
    yield "null-first", fixture(0, [("b",(1,0),[(0,(2,19))]),("b","tree",rows)])
    yield "leaf-last", fixture(500, [("last","tree",rows[:11])])


def check():
    seen = set()
    count = 0
    for label, data in cases():
        body, path = oracle(data)
        assert {0x2974441, 0x2980890, 0x2979370, 0x2eed750, 0x2975594,
                0x2f00880, 0x2f180e0, 0x2eb5d00} <= path
        seen.update(path)
        got = rust(data)
        print(label, "target", body.decode(), "rust", got.decode())
        assert got == b"200 " + body, label
        count += 1
    assert {0x35beb42, 0x455ada0, 0x2eda320, 0x2eea107, 0x2f181c0} <= seen
    print(count, "exact status and body comparisons")
    for label, addr, old, new, k in [
        ("tree-key-width", 0x35beaef, 20, 19, 50),
        ("null-tag", 0x2f194ba, 2, 1, 0),
        ("deque-value", 0x2f194b7, 20, 19, 0),
    ]:
        data = fixture(k, mixed)
        assert img.blob[img.offset(addr)] == old
        wrong, path = oracle(data, {addr:new})
        assert b"200 "+wrong != rust(data)
        print("target mutant", label, hex(addr), "rejected", wrong.decode())
    for label, off, fmt, val in [
        ("ring bounds", 0x3420, "Q", 10),
        ("node length", 0x3510+0x410, "H", 12),
        ("invalid flags", 0x3410, "B", 3),
        ("record count", 0x2340, "Q", N),
    ]:
        data = fixture(0, mixed)
        if label in ("node length", "invalid flags"):
            off = struct.unpack_from("<Q", data, off)[0]-BASE + (0xe6 if fmt=="H" else 6*22+20)
        struct.pack_into("<"+fmt, data, off, val)
        proc = sp.run([W/"star"], input=data, capture_output=True)
        assert proc.returncode == 2 and proc.stderr.strip() == label.encode(), proc
        print("Rust rejected", label)


def build():
    output = sp.check_output([
        "cargo", "+1.95.0", "build", "-j2", "--locked", "--offline",
        "--manifest-path", "src/info-api/Cargo.toml", "--target-dir", W/"build",
        "--message-format=json",
    ])
    args = ["rustc", "+1.95.0", "--edition=2021", P/"star.rs", "-o", W/"star",
            "-L", f"dependency={W}/build/debug/deps"]
    for record in map(json.loads, output.splitlines()):
        if record["reason"] == "compiler-artifact":
            name = record["target"]["name"]
            if name in ("global_constants", "info_api"):
                lib, = [s for s in record["filenames"] if s.endswith(".rlib")]
                args.extend(["--extern", f"{name}={lib}"])
    sp.run(args, check=True)


def verify_path():
    print("Linux x86-64 #115", X.SHA256)
    for start, end in [
        (0x29738e0, 0x2977559), (0x2980890, 0x2980a5c), (0x2979370, 0x2979429),
        (0x29b09f0, 0x29b1358), (0x2a53be0, 0x2a5430b), (0x2eed750, 0x2eed886),
        (0x2eed140, 0x2eed37b), (0x2f19330, 0x2f19518), (0x35bea90, 0x35beb83),
        (0x455ada0, 0x455afe1), (0x2f00c30, 0x2f018b9), (0x2eb5d00, 0x2eb68f6),
    ]:
        assert img.exact_fde(start) == (start, end)
    assert img.relative()[0x6442fa8] == 0x2980890
    assert img.relative()[0x6442978] == 0x2979370
    for site, dest in [(0x29793de, 0x29b09f0), (0x29b0a6a, 0x2a53be0),
                       (0x29b120e, 0x2a53be0), (0x2a53d5e, 0x2eed750),
                       (0x2f19444, 0x35bea90), (0x2f19472, 0x455ada0)]:
        opcode, rel = struct.unpack_from("<Bi", img.blob, img.offset(site))
        assert opcode == 0xe8 and site+5+rel == dest
        print("call", hex(site), hex(dest))


if __name__ == "__main__":
    verify_path()
    build()
    check()

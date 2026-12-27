"""MessagePack trees that write back as they were read: a map is a list of pairs in `Map`."""
import struct


class Map(list):
    def __getitem__(self, key):
        if isinstance(key, (int, slice)):
            return super().__getitem__(key)
        return next(v for k, v in self if k == key)

    def put(self, key, value):
        for i, (k, _) in enumerate(self):
            if k == key:
                self[i] = (k, value)
                return
        self.append((key, value))

    def get(self, key, default=None):
        return next((v for k, v in self if k == key), default)

    def drop(self, key):
        self[:] = [(k, v) for k, v in self if k != key]


def load(data):
    at = 0

    def take(n):
        nonlocal at
        out = data[at : at + n]
        assert len(out) == n
        at += n
        return out

    def num(fmt):
        return struct.unpack(">" + fmt, take(struct.calcsize(fmt)))[0]

    def value():
        t = take(1)[0]
        if t < 0x80:
            return t
        if t < 0x90:
            return Map((value(), value()) for _ in range(t & 15))
        if t < 0xA0:
            return [value() for _ in range(t & 15)]
        if t < 0xC0:
            return take(t & 31).decode()
        if t >= 0xE0:
            return t - 256
        if t in (0xC0, 0xC2, 0xC3):
            return {0xC0: None, 0xC2: False, 0xC3: True}[t]
        if t in (0xC4, 0xC5, 0xC6):
            return bytes(take(num("BHI"[t - 0xC4])))
        if t in (0xCA, 0xCB):
            return num("f" if t == 0xCA else "d")
        if t in (0xD9, 0xDA, 0xDB):
            return take(num("BHI"[t - 0xD9])).decode()
        if 0xCC <= t <= 0xCF:
            return num("BHIQ"[t - 0xCC])
        if 0xD0 <= t <= 0xD3:
            return num("bhiq"[t - 0xD0])
        if t in (0xDC, 0xDD):
            return [value() for _ in range(num("HI"[t - 0xDC]))]
        if t in (0xDE, 0xDF):
            return Map((value(), value()) for _ in range(num("HI"[t - 0xDE])))
        raise ValueError(hex(t))

    out = value()
    assert at == len(data)
    return out


def dump(v):
    def head(n, fix, limit, wide):
        if n < limit:
            return bytes([fix | n])
        return bytes([wide]) + struct.pack(">H", n) if n < 65536 else bytes([wide + 1]) + struct.pack(">I", n)

    if v is None:
        return b"\xc0"
    if isinstance(v, bool):
        return b"\xc3" if v else b"\xc2"
    if isinstance(v, int):
        if v >= 0:
            if v < 128:
                return bytes([v])
            for t, f, top in ((0xCC, "B", 8), (0xCD, "H", 16), (0xCE, "I", 32), (0xCF, "Q", 64)):
                if v >> top == 0:
                    return bytes([t]) + struct.pack(">" + f, v)
        if v >= -32:
            return bytes([v & 255])
        for t, f, top in ((0xD0, "b", 7), (0xD1, "h", 15), (0xD2, "i", 31), (0xD3, "q", 63)):
            if v >= -(1 << top):
                return bytes([t]) + struct.pack(">" + f, v)
    if isinstance(v, float):
        return b"\xcb" + struct.pack(">d", v)
    if isinstance(v, bytes):
        n = len(v)
        return (bytes([0xC4, n]) if n < 256 else b"\xc5" + struct.pack(">H", n)) + v
    if isinstance(v, str):
        raw = v.encode()
        n = len(raw)
        return (bytes([0xA0 | n]) if n < 32 else bytes([0xD9, n]) if n < 256 else b"\xda" + struct.pack(">H", n)) + raw
    if isinstance(v, Map):
        return head(len(v), 0x80, 16, 0xDE) + b"".join(dump(k) + dump(x) for k, x in v)
    if isinstance(v, list):
        return head(len(v), 0x90, 16, 0xDC) + b"".join(map(dump, v))
    raise ValueError(v)


def show(v, depth=0, name="", out=print):
    pad = "  " * depth
    if isinstance(v, Map) and v:
        out(f"{pad}{name}{{")
        for k, x in v:
            show(x, depth + 1, f"{k}: ", out)
        out(pad + "}")
    elif isinstance(v, list) and v and len(repr(v)) > 150:
        out(f"{pad}{name}[")
        for x in v:
            show(x, depth + 1, "- ", out)
        out(pad + "]")
    else:
        out(f"{pad}{name}{v!r}")

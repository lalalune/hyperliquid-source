"""Independent oracle for the timeout line. Never open a connection."""
import ipaddress
import json
import struct

STAMP = (
    "2024-02-29T07:08:09.010203",
    "1970-01-01T00:00:00",
    "2016-12-31T23:59:60.999999999",
    "2000-01-01T12:00:00.001",
    "+10000-01-01T00:00:00.000000001",
)
LABEL = "Rpc connection timed out"
SIZES = (126, 127, 128, 129, 255, 256, 257, 511, 512, 513, 16383, 16384, 16385, 65535, 65536, 65537)


def encode(stamp, addr, port, scope, message):
    if addr.version == 4:
        host = str(addr)
    else:
        host = "::ffff:" + str(addr.ipv4_mapped) if addr.ipv4_mapped else str(addr)
        if scope:
            host += f"%{scope}"
        host = "[" + host + "]"
    row = [STAMP[stamp], [LABEL, f"{host}:{port}", message]]
    return json.dumps(row, ensure_ascii=False, separators=(",", ":")).encode() + b"\n"


def cases():
    for n in range(256):
        stamp = n % len(STAMP)
        error = ("", '"\\\t\n\r\b\f\0', "λ尾🦀", "a/b\u2028\u2029", chr(n))[stamp]
        port = n * 257
        a = ipaddress.IPv4Address(bytes((n, 255-n, n, 0)))
        yield stamp, a, port, 0, 0, error
        yield stamp, ipaddress.IPv6Address("::ffff:" + str(a)), port, n, 0, error
        v6 = ipaddress.IPv6Address(bytes([n])*16)
        yield stamp, v6, port, 31, (0, n, 2**32-1)[n % 3], error
    for ip in ("::", "::1", "fe80::1", "2001:db8:0:1:0:0:0:1", "ffff:"*7+"ffff"):
        yield 0, ipaddress.IPv6Address(ip), 65535, 2**32-1, 2**32-1, "".join(map(chr, range(32)))
    loop = ipaddress.IPv4Address("192.0.2.5")
    prefix = len(encode(1, loop, 0, 0, ""))-1
    for size in SIZES:
        yield 1, loop, 0, 0, 0, "x"*(size-prefix)


def fixture():
    source, lines = bytearray(), bytearray()
    for stamp, addr, port, flow, scope, message in cases():
        data = message.encode()
        source.extend(struct.pack("<BBHII16sI", stamp, addr.version, port, flow, scope,
                                  addr.packed.ljust(16, b"\0"), len(data)))
        source.extend(data)
        lines.extend(encode(stamp, addr, port, scope, message))
    return bytes(source), bytes(lines)

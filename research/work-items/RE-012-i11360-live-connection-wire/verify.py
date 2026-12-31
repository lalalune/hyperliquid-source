#!/usr/bin/env python3
"""RE-012 #11360: one live connection between two #115 nodes, message by message.

    python3 -B verify.py               # rerun everything and compare with the retained files
    python3 -B verify.py --self-test   # also require every byte patch to change the vectors
    python3 -B verify.py --write       # rewrite the retained files

Nothing here opens a socket or executes the node. native.py interprets the pinned bytes.
"""
import json
import struct
import sys

import native as N
from native import HERE, X

HEADER, qc, timeout = N.CERT.HEADER, N.CERT.qc, N.CERT.timeout
U64 = (0, 250, 251, 65535, 65536, (1 << 32) - 1, 1 << 32, (1 << 64) - 1)
STREAM_LIMIT, SMALL_LIMIT = 10_000_000, 1000

# Direct calls that place each codec in the connection: (call site, caller FDE, callee).
CALLS = [
    # stream dialer 0x5a64aa0 on port 4001
    (0x5A668D8, 0x5A64AA0, 0x5860F30), (0x5A66926, 0x5A64AA0, 0x5AB6CE0), (0x5A66C2E, 0x5A64AA0, 0x5AB4390),
    # stream listener connection 0x2ad0db0
    (0x2AD14E2, 0x2AD0DB0, 0x2B79E30), (0x2B79EB1, 0x2B79E30, 0x2B788E0), (0x2B79F70, 0x2B79E30, 0x2700010),
    (0x2AD2CB4, 0x2AD0DB0, 0x2B7A140), (0x2B7A182, 0x2B7A140, 0x2700CC0), (0x2B7A1B7, 0x2B7A140, 0x2B7A290),
    (0x2AD43DA, 0x2AD0DB0, 0x2B7A290),
    # stream message producer (server) and reader (dialer)
    (0x5A63138, 0x5A63100, 0x5861530), (0x5A80CB9, 0x5A806F0, 0x5AB4390), (0x5A80DE7, 0x5A806F0, 0x5860BB0),
    # request exchange 0x5a6a640 and its server 0x5a60a50 on port 4002
    (0x5A6B4B8, 0x5A6A640, 0x5861830), (0x5A6B4FF, 0x5A6A640, 0x5AB6CE0), (0x5A61255, 0x5A60A50, 0x5AB4390),
    (0x5A6146E, 0x5A60A50, 0x5860970), (0x5A61082, 0x5A60A50, 0x58616B0), (0x5A610CB, 0x5A60A50, 0x5AB6CE0),
    (0x5A6B78C, 0x5A6A640, 0x5AB4390), (0x5A6B8B5, 0x5A6A640, 0x58606F0),
    # codecs below the selector wrappers
    (0x5823655, 0x58235D0, 0x5821F30), (0x58234BB, 0x5823480, 0x4FB5AE0), (0x582353A, 0x5823480, 0x4FB5CE0),
    (0x582422B, 0x58241F0, 0x5AAA740), (0x58242AA, 0x58241F0, 0x5AAAB70),
]

CONTROLS = [
    ("greeting_id", N.GREETING_WRITE, 0x582367B, "c6043000", "c6043001"),
    ("request_tag_two", N.REQUEST_READ, 0x5AAC6CC, "83f802", "83f803"),
    ("request_second_word", N.REQUEST_WRITE, 0x5AAABCD, "498b5710", "498b5708"),
    ("stream_absent_attachments", N.STREAM_WRITE, 0x4FB5F1A, "c6043000", "c6043001"),
    ("stream_present_attachments", N.STREAM_WRITE, 0x4FB5DE4, "c6040101", "c6040100"),
    ("stream_tx_tag", N.STREAM_READ, 0x4EFF62A, "83f801", "83f802"),
]


def v(value):
    for tag, size in ((None, 1), (251, 2), (252, 4), (253, 8)):
        if value < (251 if tag is None else 1 << 8 * size):
            return value.to_bytes(size, "little") if tag is None else bytes([tag]) + value.to_bytes(size, "little")


def attachments(*lengths):
    rows = b"".join(bytes([0x40 + i]) * 32 + v(n) + bytes((i + k) % 251 for k in range(n))
                    for i, n in enumerate(lengths))
    return b"\1" + v(len(lengths)) + rows


# ---- vectors: (message, case, input, limit) -------------------------------------------------------
def greeting_cases():
    for name, text in (("live-0", "000000"), ("live-1", "000100"), ("abci-0", "010000"), ("abci-1", "010100"),
                       ("wide", "01fb0100fc00000000"), ("suffix", "000000ff"), ("empty", ""), ("abci-only", "00"),
                       ("no-id", "0001"), ("abci-2", "020000"), ("group-2", "000200"), ("id-1", "000101"),
                       ("group-u64", "00fd"), ("group-short", "00fc0102")):
        yield name, bytes.fromhex(text), SMALL_LIMIT
    for limit in (0, 4, 8, 9):
        yield "limit-%d" % limit, bytes(3), limit


def request_cases():
    for a, b in list(zip(U64, reversed(U64))) + [(5, 300), (300, 5)]:
        yield "blocks-%d-%d" % (a, b), b"\0" + v(a) + v(b), SMALL_LIMIT
    for name, text in (("peers", "01"), ("status", "02"), ("peers-suffix", "01aa"), ("wide", "fb0000fb0500fc06000000"),
                       ("empty", ""), ("no-first", "00"), ("no-second", "0005"), ("tag-3", "03"),
                       ("tag-max", "fcffffffff"), ("tag-u64", "fd"), ("tag-u128", "fe"), ("tag-reserved", "ff"),
                       ("first-u128", "00fe"), ("second-reserved", "0005ff"), ("first-short", "00fc0102")):
        yield name, bytes.fromhex(text), SMALL_LIMIT
    for limit in (3, 4, 11, 12, 19, 20):
        yield "limit-%d" % limit, bytes([0, 5, 6]), limit


def stream_cases():
    block = b"\0" + HEADER + b"\0" + qc() + b"\0"
    yield "block-only", block + b"\0", STREAM_LIMIT
    for name, lengths in (("none", ()), ("one-empty", (0,)), ("one", (3,)), ("widths", (250, 251))):
        yield "attached-" + name, block + attachments(*lengths), STREAM_LIMIT
    for length in (0, 1, 250, 251, 65535, 65536):
        yield "tx-%d" % length, b"\1" + v(length) + bytes(k % 253 for k in range(length)), STREAM_LIMIT
    # signed certificates: signer order and repeated signers on the wire
    for keys in ("A", "AB", "BA", "BAB", "CBA"):
        yield "qc-" + keys, b"\0" + HEADER + b"\0" + qc(keys) + b"\0\0", STREAM_LIMIT
        yield "tc-" + keys, b"\0" + HEADER + timeout(rows=keys) + b"\0\0", STREAM_LIMIT
    yield "tc-all", b"\0" + HEADER + timeout("BA", "CC", "AB") + b"\0\0", STREAM_LIMIT
    yield ("proof", b"\0" + HEADER + b"\0" + qc("BA") + b"\1" + HEADER + timeout(rows="BAB") + qc("BB")
           + attachments(3), STREAM_LIMIT)
    yield "suffix", block + b"\0\xaa\xbb", STREAM_LIMIT
    yield "wide", b"\xfb\0\0" + block[1:] + b"\1\xfb\0\0", STREAM_LIMIT
    # rejected
    for name, body in (("empty", b""), ("tag-2", b"\2"), ("tag-u64", b"\xfd"), ("tx-no-length", b"\1"),
                       ("tx-short", b"\1\5abc"), ("tx-u128", b"\1\xfe"), ("tx-huge", b"\1" + v((1 << 63) - 1)),
                       ("block-short", block[:40]), ("parent-2", b"\0" + HEADER + b"\2"),
                       ("certificate-option", b"\0" + HEADER + timeout()[:-1] + b"\3"),
                       ("proof-option", block[:-1] + b"\2"), ("attachments-missing", block),
                       ("attachments-option", block + b"\2"), ("attachments-count", block + b"\1"),
                       ("attachment-hash", block + b"\1\1" + bytes(31)),
                       ("attachment-short", block + b"\1\1" + bytes(32) + b"\5ab")):
        yield name, body, STREAM_LIMIT
    whole = block + attachments(3)
    for limit in (3, 4, 100, 194, 195, 202, 203, 283, 1000):
        yield "limit-%d" % limit, whole, limit
    for limit in (11, 12, 14, 15):
        yield "tx-limit-%d" % limit, b"\1\3abc", limit


MESSAGES = (("greeting", N.GREETING_READ, N.GREETING_WRITE, greeting_cases),
            ("request", N.REQUEST_READ, N.REQUEST_WRITE, request_cases),
            ("stream", N.STREAM_READ, N.STREAM_WRITE, stream_cases))


def describe(n, message):
    """Text form of a decoded value from its fields in memory."""
    mem = n.m.memory
    if message == "greeting":
        return "%d:%d" % tuple(mem.bytes_at(N.OUT + 1, 2))
    if message == "request":
        tag, first, second = struct.unpack("<3Q", mem.bytes_at(N.OUT + 8, 24))
        return "blocks:%d:%d" % (first, second) if tag == 0 else {1: "peers", 2: "status"}[tag]
    block, other = struct.unpack("<2Q", mem.bytes_at(N.OUT + 8, 16))
    if block == 0:
        return "tx:%d" % mem.read(other + 0x20, 8)
    return "block:%s" % ("-" if other == 0 else mem.read(other + 0x20, 8))


def observe(image, message, reader, writer, body, limit, patches=None):
    n = N.Native(image, patches)
    charged, left = n.codec(reader, body, limit)
    result = n.failed() or describe(n, message)
    seen = n.m.seen
    # The caller's wrapper must agree. It reports no unread suffix to its caller.
    n = N.Native(image, patches)
    n.m.seen = seen
    n.decode(reader, body, limit)
    failed = n.failed()
    if (failed or describe(n, message)) != result:
        raise X.Halt("wrapper and codec disagree")
    encoded = "-"
    if not failed:
        value = N.OUT + (1 if message == "greeting" else 8)
        encoded = n.encode(writer, value).hex()
        # and the reader accepts what the writer produced, with the same value
        second = N.Native(image, patches)
        second.decode(reader, bytes.fromhex(encoded), STREAM_LIMIT)
        if (second.failed() or describe(second, message)) != result or \
                second.encode(writer, value).hex() != encoded:
            raise X.Halt("written value is not stable")
        seen |= second.m.seen
    return (charged, left, result, encoded), seen


def vectors(image, only=None, patches=None):
    rows, seen = [], set()
    for message, reader, writer, cases in MESSAGES:
        if only and message != only:
            continue
        for case, body, limit in cases():
            try:
                row, visited = observe(image, message, reader, writer, body, limit, patches)
                seen |= visited
            except X.Halt as error:
                if patches is None:
                    raise
                row = ("halt", str(error))
            if row[-1] == body.hex():
                row = (*row[:-1], "=")
            rows.append("\t".join(map(str, (message, case, body.hex(), limit, *row))))
    return rows, seen


# ---- transcript -----------------------------------------------------------------------------------
def send(image, writer, body, port):
    cls = {"listener": N.LISTENER.ListenerRun, "rpc": N.WRITER.Run}[writer]
    run = cls(image, {"payload": body, "port": port, "seconds": None})
    (events, elapse), = N.WRITER.parse_script("4000000")
    result = run.poll(events, elapse)
    if result["result"] != ("ok",) or run.durations != [20.0]:
        raise X.Halt("frame write")
    return bytes(run.written)


def receive(image, reader, frame, limit):
    run = N.READER.Run(image, reader, {"time_header": True, "desc": "frame", "limit": limit})
    result = run.poll([("d", frame)], False)["result"]
    if result[0] != "ok":
        raise X.Halt("frame read: %r" % (result,))
    return bytes.fromhex(result[1])


def transcript(image):
    """Every body below is written by #115 code, framed, unframed and read back by the peer's #115 code."""
    block = b"\0" + HEADER + b"\0" + qc("AB") + b"\0"
    client = N.CERT.base.client(17, True)

    def simple(message, value):
        reader, writer = next((r, w) for m, r, w, _ in MESSAGES if m == message)
        n = N.Native(image)
        if message == "stream":
            n.decode(reader, value, STREAM_LIMIT)
            wire = n.encode(writer, N.OUT + 8)
        else:
            n.m.memory.put_bytes(N.VALUE, value)
            wire = n.encode(writer, N.VALUE)

        def back(body, limit):
            peer = N.Native(image)
            peer.decode(reader, body, limit)
            return peer.failed() or describe(peer, message)
        return wire, back

    def live():
        n = N.Native(image)
        n.decode(N.REPLY_READ, b"\3", SMALL_LIMIT)
        n.m.memory.write(N.VALUE, 8, N.OUT - 0x10)  # shared owner, value after the two counters
        wire = n.encode(N.REPLY_WRITE, N.VALUE)

        def back(body, limit):
            peer = N.Native(image)
            peer.decode(N.REPLY_READ, body, limit)
            word = peer.m.memory.read(N.OUT, 8)
            return "live" if word == N.NICHE + 2 else "other:%#x" % word
        return wire, back

    def reply():
        n = N.Native(image)
        n.decode(N.RESPONSE_READ, b"\0\0\1" + client, STREAM_LIMIT)
        wire = n.encode(N.RESPONSE_WRITE, N.OUT)

        def back(body, limit):
            peer = N.Native(image)
            peer.decode(N.RESPONSE_READ, body, limit)
            tag, result, _, _, rows = struct.unpack("<5Q", peer.m.memory.bytes_at(N.OUT, 40))
            if (tag, result) != (3, 0):
                raise X.Halt("reply value")
            return "clients:%d" % rows
        return wire, back

    steps = [
        ("A1", "dialer", 4001, "greeting", "rpc", "listener", SMALL_LIMIT, simple("greeting", b"\0\0")),
        ("A2", "listener", 50000, "live", "listener", "rpc", SMALL_LIMIT, live()),
        ("A3", "listener", 50000, "stream-block", "listener", "rpc", STREAM_LIMIT,
         simple("stream", block + attachments(3))),
        ("A4", "listener", 50000, "stream-tx", "listener", "rpc", STREAM_LIMIT, simple("stream", b"\1\3abc")),
        ("A5", "listener", 50000, "stream-tx-lz4", "listener", "rpc", STREAM_LIMIT,
         simple("stream", b"\1" + v(1100) + bytes(1100))),
        ("B1", "dialer", 4002, "request", "rpc", "rpc", SMALL_LIMIT,
         simple("request", struct.pack("<3Q", 0, 17, 18))),
        ("B2", "server", 50001, "reply", "rpc", "rpc", 20_000_000, reply()),
    ]
    rows = ["step\tsender\tpeer_port\tmessage\tframe_writer\tframe_reader\tlimit\tframe\tbody\tread"]
    for step, sender, port, message, writer, reader, limit, (wire, back) in steps:
        frame = send(image, writer, wire, port)
        body = receive(image, reader, frame, limit)
        if body != wire:
            raise X.Halt("frame round trip")
        rows.append("\t".join((step, sender, str(port), message, writer, reader, str(limit), frame.hex(), body.hex(),
                               back(body, limit))))
    return rows


def calls(image):
    rows = ["call\tcaller\tcallee"]
    for site, caller, callee in CALLS:
        at = image.offset(site)
        target = site + 5 + struct.unpack_from("<i", image.blob, at + 1)[0]
        if image.blob[at] != 0xE8 or target != callee or image.fde(site)[0] != caller:
            raise X.EvidenceError("call at %#x" % site)
        rows.append("%#x\t%#x\t%#x" % (site, caller, callee))
    return rows


def controls(image, rows):
    out = []
    for name, entry, va, old, new in CONTROLS:
        old, new = bytes.fromhex(old), bytes.fromhex(new)
        at = image.offset(va)
        if image.blob[at:at + len(old)] != old:
            raise X.EvidenceError("%s: %s" % (name, image.blob[at:at + len(old)].hex()))
        message = next(m for m, r, w, _ in MESSAGES if entry in (r, w))
        base = [row for row in rows if row.startswith(message + "\t")]
        changed, _ = vectors(image, message, {va + i: b for i, b in enumerate(new)})
        count = sum(a != b for a, b in zip(base, changed))
        if not count:
            raise X.EvidenceError("%s changed nothing" % name)
        out.append({"name": name, "va": "%#x" % va, "old": old.hex(), "new": new.hex(),
                    "changed": count, "cases": len(base)})
    return out


def main():
    image = X.load_image()
    rows, seen = vectors(image)
    entries = [va for va in N.REAL if va in seen]
    wire = transcript(image)
    files = {
        "calls.tsv": calls(image),
        "vectors.tsv": ["message\tcase\tinput\tlimit\tcharged\tleft\tresult\tencoded"] + rows,
        "transcript.tsv": wire,
        "fdes.tsv": ["start\tend\tsha256\texecuted"] + ["%#x\t%#x\t%s\t%d" % (
            start, end, digest, sum(start <= pc < end for pc in seen))
            for start, end, digest in N.fde_rows(image, entries)],
    }
    write = "--write" in sys.argv
    if write or "--self-test" in sys.argv:
        files["controls.json"] = [json.dumps(controls(image, rows), indent=1, sort_keys=True)]
    for name, lines in files.items():
        text = "\n".join(lines) + "\n"
        if write:
            (HERE / name).write_text(text)
        elif (HERE / name).read_text() != text:
            raise SystemExit("drift in " + name)
    encoded = [row.split("\t") for row in rows]
    print(X.SHA256)
    for message, *_ in MESSAGES:
        some = [r for r in encoded if r[0] == message]
        good = [r for r in some if r[-1] != "-"]
        print("%s: %d inputs, %d written back, %d differ from their input" % (
            message, len(some), len(good), sum(r[-1] != "=" for r in good)))
    print("calls=%d transcript=%d functions=%d%s" % (len(CALLS), len(wire) - 1, len(entries),
          " controls=%d" % len(CONTROLS) if "controls.json" in files else ""))


if __name__ == "__main__":
    main()

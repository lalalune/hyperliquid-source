#!/usr/bin/env python3
"""RE-012 #11360: node #115 reads and writes the bytes that our own processes exchanged.

    python3 -B verify.py               # check every row of wire.tsv against #115 code
    python3 -B verify.py --self-test   # also require byte patches of #115 to break rows
    python3 -B verify.py --write       # rewrite read.tsv and controls.json

wire.tsv was captured from the sockets of hl-node processes built from this repository, by
src/hl-node/tests/client_records_processes.rs. Nothing here opens a socket or executes the node. The
harness of RE-012-i11360-live-connection-wire interprets the pinned bytes.
"""
import hashlib
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "RE-012-i11360-live-connection-wire"
PINNED = {"native.py": "2f23088e0250fd81dc743fc1d127d2d8ea3cf95e66e9caba7bf22b6c8ad2fa63",
          "verify.py": "193189b26fd7839cc9cf128d01531519e95cc5ad42a05bfb2ff9707d4850d68c"}
for name, digest in PINNED.items():
    if hashlib.sha256((BASE / name).read_bytes()).hexdigest() != digest:
        raise SystemExit("harness changed: " + name)
sys.path.insert(0, str(BASE))
import native as N  # noqa: E402
from native import X  # noqa: E402

import importlib.util  # noqa: E402

spec = importlib.util.spec_from_file_location("live_connection", BASE / "verify.py")
LIVE = importlib.util.module_from_spec(spec)
spec.loader.exec_module(LIVE)

SMALL, STREAM, BLOCKS = 1000, 10_000_000, 20_000_000
# Reply tags as the reader 0x5821aa0 stores them: 2^63 plus the tag less one.
REPLIES = {1: "no-quorum", 2: "live", 3: "at-capacity", 4: "rate-limited"}

# #115 functions that no row of that harness reaches: reader and two writers of a status, and the
# reader of one transaction hash in a header, called through a pointer at 0x5824470.
EXTRA = {0x5AABD20, 0x5AA9710, 0x5AA9850, 0x4E182E0}
N.REAL |= EXTRA

CONTROLS = [  # name, address, old, new, message kind
    ("stream_absent_attachments", 0x4FB5F1A, "c6043000", "c6043001", "stream"),
    ("stream_present_attachments", 0x4FB5DE4, "c6040101", "c6040100", "stream"),
    ("request_second_word", 0x5AAABCD, "498b5710", "498b5708", "request"),
]


def greeting_reply(image, body, patches):
    n = N.Native(image, patches)
    n.decode(N.REPLY_READ, body, SMALL)
    word = n.m.memory.read(N.OUT, 8)
    n.m.memory.write(N.VALUE, 8, N.OUT - 0x10)
    if word - N.NICHE not in REPLIES:
        raise X.Halt("reply word %#x" % word)
    return REPLIES[word - N.NICHE], n.encode(N.REPLY_WRITE, N.VALUE)


def response(image, body, patches):
    n = N.Native(image, patches)
    n.decode(N.RESPONSE_READ, body, BLOCKS)
    tag, result, _, _, rows = struct.unpack("<5Q", n.m.memory.bytes_at(N.OUT, 40))
    text = ("clients:%d" % rows if result == 0 else "refused") if tag == 3 else "response"
    return text, n.encode(N.RESPONSE_WRITE, N.OUT)


def simple(message):
    reader, writer = next((r, w) for m, r, w, _ in LIVE.MESSAGES if m == message)

    def run(image, body, patches):
        n = N.Native(image, patches)
        n.decode(reader, body, STREAM)
        if n.failed():
            return n.failed(), b""
        value = N.OUT + (1 if message == "greeting" else 8)
        return LIVE.describe(n, message), n.encode(writer, value)
    return run


def kind(name, port, sender):
    """Message kind, frame writer, frame reader, reader limit and codec of a row."""
    if sender == "dialer":
        message = "greeting" if port == 4001 else "request"
        return message, "rpc", "listener" if port == 4001 else "rpc", SMALL, simple(message)
    if port == 4002:
        return "response", "rpc", "rpc", BLOCKS, response
    if "/stream-" in name:
        return "stream", "listener", "rpc", STREAM, simple("stream")
    return "reply", "listener", "rpc", SMALL, greeting_reply


def check(image, rows, only=None, patches=None):
    out = []
    for name, port, sender, frame in rows:
        port, frame = int(port), bytes.fromhex(frame)
        message, writer, reader, limit, codec = kind(name, port, sender)
        if only and message != only:
            continue
        if not frame:  # closed without a reply
            out.append((name, sender, message, 0, 0, "-", "closed"))
            continue
        body = LIVE.receive(image, reader, frame, limit)
        try:
            text, encoded = codec(image, body, patches)
        except X.Halt as error:
            if patches is None:
                raise
            text, encoded = "halt: %s" % error, b""
        if encoded != body:
            text += " (written back as %d other bytes)" % len(encoded)
        elif LIVE.send(image, writer, encoded, 50000) != frame:
            text += " (framed differently)"
        else:
            text += " ="
        out.append((name, sender, message, frame[4], len(body), hashlib.sha256(body).hexdigest()[:16], text))
    return ["\t".join(map(str, row)) for row in out]


def controls(image, rows):
    out = []
    for name, va, old, new, message in CONTROLS:
        old, new = bytes.fromhex(old), bytes.fromhex(new)
        at = image.offset(va)
        if image.blob[at:at + len(old)] != old:
            raise X.EvidenceError(name)
        base = check(image, rows, message)
        changed = check(image, rows, message, {va + i: b for i, b in enumerate(new)})
        count = sum(a != b for a, b in zip(base, changed))
        if not count:
            raise X.EvidenceError("%s changed nothing" % name)
        out.append({"name": name, "va": "%#x" % va, "old": old.hex(), "new": new.hex(),
                    "changed": count, "rows": len(base)})
    return out


def main():
    image = X.load_image()
    rows = [line.split("\t") for line in (HERE / "wire.tsv").read_text().splitlines()]
    read = check(image, rows)
    bad = [row for row in read if not row.endswith(("=", "closed"))]
    if bad:
        raise SystemExit("differs from #115:\n" + "\n".join(bad))
    files = {"read.tsv": ["row\tsender\tmessage\tlz4\tbody_bytes\tbody_sha256_16\tread_and_written"] + read}
    write = "--write" in sys.argv
    if write or "--self-test" in sys.argv:
        files["controls.json"] = [json.dumps(controls(image, rows), indent=1, sort_keys=True)]
    for name, lines in files.items():
        text = "\n".join(lines) + "\n"
        if write:
            (HERE / name).write_text(text)
        elif (HERE / name).read_text() != text:
            raise SystemExit("drift in " + name)
    closed = sum(row.endswith("closed") for row in read)
    print(X.SHA256)
    print("rows=%d identical=%d closed=%d%s" % (len(read), len(read) - closed, closed,
          " controls=%d" % len(CONTROLS) if "controls.json" in files else ""))


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""RE-012 #11360 Slice 2: interpret pinned node #115 ELF frame readers/writers and body
codecs over every valid AND malformed frame exchanged by i11360_slice2_compat.rs.

    python3 -B verify.py               # check every row of wire.tsv against #115 code
    python3 -B verify.py --self-test   # also require #115 byte patches to alter rows
    python3 -B verify.py --write       # rewrite read.tsv and controls.json

Nothing here opens a socket or executes the captured binary. The pinned harness of
RE-012-i11360-live-connection-wire runs tools/x86_115.py over authenticated #115 bytes.
"""
import hashlib
import importlib.util
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "RE-012-i11360-live-connection-wire"
PINNED = {
    "native.py": "2f23088e0250fd81dc743fc1d127d2d8ea3cf95e66e9caba7bf22b6c8ad2fa63",
    "verify.py": "193189b26fd7839cc9cf128d01531519e95cc5ad42a05bfb2ff9707d4850d68c",
}
for name, digest in PINNED.items():
    if hashlib.sha256((BASE / name).read_bytes()).hexdigest() != digest:
        raise SystemExit("harness changed: " + name)

sys.path.insert(0, str(BASE))
import native as N  # noqa: E402
from native import X  # noqa: E402

spec = importlib.util.spec_from_file_location("live_connection", BASE / "verify.py")
LIVE = importlib.util.module_from_spec(spec)
spec.loader.exec_module(LIVE)

SMALL, STREAM = 1000, 10_000_000
REPLIES = {1: "no-quorum", 2: "live", 3: "at-capacity", 4: "rate-limited"}

# #115 byte-patch negative controls (each mutates a real #115 decoder/writer instruction).
CONTROLS = [
    ("greeting_id_write", 0x582367B, "c6043000", "c6043001", "greeting"),
    ("request_tag_two", 0x5AAC6CC, "83f802", "83f803", "request"),
    ("stream_tx_tag", 0x4EFF62A, "83f801", "83f802", "stream"),
]


def is_expected_malformed(name):
    if name.startswith("malformed/"):
        return not any(k in name for k in ("marker2-", "recovery-"))
    if name.startswith("failover/stream-"):
        return True
    return False


def classify(name, port, sender):
    if sender == "dialer":
        msg = "greeting" if port == 4001 else "request"
        reader = "listener" if port == 4001 else "rpc"
        return msg, "rpc", reader, SMALL
    if "/stream-" in name:
        return "stream", "listener", "rpc", STREAM
    return "reply", "listener", "rpc", SMALL


def run_frame_reader(image, reader, frame, limit):
    # Provide the raw bytes followed by EOF if the declared payload length exceeds
    # the captured bytes (truncated frame control).
    declared = int.from_bytes(frame[:4], "big") if len(frame) >= 5 else 0
    events = [("d", frame)]
    if declared <= limit and len(frame) < 5 + declared:
        events.append(("d", b""))
    run = N.READER.Run(image, reader, {"time_header": True, "desc": "frame", "limit": limit})
    return run.poll(events, False)["result"]


def eval_codec(image, message, body, limit, patches):
    if message == "reply":
        n = N.Native(image, patches)
        n.decode(N.REPLY_READ, body, limit)
        word = n.m.memory.read(N.OUT, 8)
        if word - N.NICHE not in REPLIES:
            return False, "reply-err:%#x" % word, b""
        n.m.memory.write(N.VALUE, 8, N.OUT - 0x10)
        return True, REPLIES[word - N.NICHE], n.encode(N.REPLY_WRITE, N.VALUE)
    reader, writer = next((r, w) for m, r, w, _ in LIVE.MESSAGES if m == message)
    n = N.Native(image, patches)
    n.decode(reader, body, limit)
    failed = n.failed()
    if failed:
        return False, failed, b""
    value = N.OUT + (1 if message == "greeting" else 8)
    return True, LIVE.describe(n, message), n.encode(writer, value)


def check(image, rows, only=None, patches=None):
    out = []
    for name, port, sender, frame_hex in rows:
        port, frame = int(port), bytes.fromhex(frame_hex)
        message, writer, reader, limit = classify(name, port, sender)
        if only and message != only:
            continue
        if not frame:
            out.append((name, sender, message, "-", 0, "-", "closed"))
            continue
        expected_bad = is_expected_malformed(name)
        fr = run_frame_reader(image, reader, frame, limit)
        if fr[0] != "ok":
            status = "frame-rejected:" + ":".join(str(x) for x in fr[1:] if x)
            if not expected_bad and patches is None:
                raise SystemExit("valid row rejected at frame layer: %s -> %s" % (name, status))
            out.append((name, sender, message, frame[4], 0, "-", status))
            continue
        body = bytes.fromhex(fr[1])
        digest16 = hashlib.sha256(body).hexdigest()[:16]
        try:
            ok, text, encoded = eval_codec(image, message, body, limit, patches)
        except X.Halt as error:
            if patches is None:
                raise
            ok, text, encoded = False, "halt:%s" % error, b""
        if not ok:
            status = "codec-rejected:" + text
            if not expected_bad and patches is None:
                raise SystemExit("valid row rejected at codec layer: %s -> %s" % (name, status))
            out.append((name, sender, message, frame[4], len(body), digest16, status))
            continue
        if expected_bad and patches is None:
            raise SystemExit("malformed row unexpectedly accepted by #115: %s -> %s" % (name, text))
        if encoded != body:
            text += " (rewritten:%d)" % len(encoded)
        else:
            reframed = LIVE.send(image, writer, encoded, 50000)
            if reframed == frame:
                text += " ="
            elif frame[4] not in (0, 1) and reframed == frame[:4] + b"\x00" + frame[5:]:
                text += " =raw-non1-marker"
            else:
                text += " (framed-differently)"
        out.append((name, sender, message, frame[4], len(body), digest16, text))
    return ["\t".join(map(str, row)) for row in out]


def controls(image, rows):
    out = []
    for name, va, old_hex, new_hex, message in CONTROLS:
        old, new = bytes.fromhex(old_hex), bytes.fromhex(new_hex)
        at = image.offset(va)
        if image.blob[at:at + len(old)] != old:
            raise X.EvidenceError(name)
        base = check(image, rows, message)
        changed = check(image, rows, message, {va + i: b for i, b in enumerate(new)})
        count = sum(a != b for a, b in zip(base, changed))
        if not count:
            raise X.EvidenceError("%s changed nothing" % name)
        out.append({
            "name": name,
            "va": "%#x" % va,
            "old": old_hex,
            "new": new_hex,
            "changed": count,
            "rows": len(base),
        })
    return out


def main():
    image = X.load_image()
    rows = [line.split("\t") for line in (HERE / "wire.tsv").read_text().splitlines() if line]
    read = check(image, rows)
    files = {"read.tsv": ["row\tsender\tmessage\tmarker\tbody_bytes\tbody_sha256_16\tresult"] + read}
    write = "--write" in sys.argv
    if write or "--self-test" in sys.argv:
        files["controls.json"] = [json.dumps(controls(image, rows), indent=1, sort_keys=True)]
    for name, lines in files.items():
        text = "\n".join(lines) + "\n"
        if write:
            (HERE / name).write_text(text)
        elif (HERE / name).read_text() != text:
            raise SystemExit("drift in " + name)
    rejected = sum(("frame-rejected:" in r or "codec-rejected:" in r) for r in read)
    closed = sum(r.endswith("\tclosed") for r in read)
    accepted = len(read) - rejected - closed
    print(X.SHA256)
    print(
        "rows=%d accepted=%d rejected=%d closed=%d%s"
        % (
            len(read),
            accepted,
            rejected,
            closed,
            " controls=%d" % len(CONTROLS) if "controls.json" in files else "",
        )
    )


if __name__ == "__main__":
    main()

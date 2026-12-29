#!/usr/bin/env python3
"""RE-012 #11360: GossipRpcResponse (Peers, GossipStatus, and ClientBlocks with long certs & times).

    python3 -B verify.py               # rerun everything and compare with retained files
    python3 -B verify.py --self-test   # also require every .text patch control to change vectors
    python3 -B verify.py --write       # rewrite retained files

Extends the pinned live-connection-wire & stream-certificates-and-times x86_115 harnesses
to cover GossipRpcResponse (`0x5aac7c0` -> `0x5822f70` / `0x5aaa810`) in both directions
(decode -> encode -> decode stability):
  1. GossipRpcResponse::Peers (tag 1: `0x4de6210` / `0x5aaa460`) — empty, single, unsorted,
     duplicate IP last-wins, 21-row long sort, 65-row tree, non-minimal varints, rejections.
  2. GossipRpcResponse::GossipStatus (tag 2: `0x5aabd20` / `0x5aa9850`) — None, Some(None),
     Some(Some(round)), u64::MAX, non-minimal varints, rejections.
  3. GossipRpcResponse::ClientBlocks (tag 0) — all 7 ClientBlocksError variants + invalid tag,
     long certificates (4..129 signers across 20->21 short->long sort & 64->65 array->tree,
     duplicate signers last-wins, QC/TC/optional/proof, multi-block), and valid/invalid block
     timestamps (`invalid time secs=S nsecs=N`), closing the explicit limitation in
     RE-012-i11360-stream-certificates-and-times/README.md.

No socket is opened and the pinned #115 binary is never executed.
"""
import argparse
import hashlib
import importlib.util
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "RE-012-i11360-live-connection-wire"
STREAM = HERE.parent / "RE-012-i11360-stream-certificates-and-times"

for folder, name, digest in [
    (BASE, "native.py", "2f23088e0250fd81dc743fc1d127d2d8ea3cf95e66e9caba7bf22b6c8ad2fa63"),
    (BASE, "verify.py", "193189b26fd7839cc9cf128d01531519e95cc5ad42a05bfb2ff9707d4850d68c"),
    (STREAM, "verify.py", "8b61e43c24895870d8b20abfa72a0ed5e9f87313d3979c2291dcb53fba6aa6a4"),
]:
    if hashlib.sha256((folder / name).read_bytes()).hexdigest() != digest:
        raise SystemExit(f"upstream harness digest changed: {folder.name}/{name}")

sys.path.insert(0, str(BASE))
spec_stream = importlib.util.spec_from_file_location("stream_certs", STREAM / "verify.py")
S = importlib.util.module_from_spec(spec_stream)
spec_stream.loader.exec_module(S)

V, N, X, v = S.V, S.N, S.X, S.v

RPC_EXTRA = {
    # Peers decode (0x4de6210) + sorting/tree helpers + u32/u64 readers
    0x4DE6210, 0x58251A0, 0x580BBF0, 0x53EF680, 0x515D170, 0x5825E60,
    0x5B2D7C0, 0x5801CA0, 0x5200E60, 0x5827C90, 0x5821340,
    # Peers size & write (0x5aaac40 / 0x5aaa810 callees)
    0x5200490, 0x58272E0, 0x5AAA460, 0x5AA9710, 0x5AA9850,
    0x4FB65F0, 0x5963A10,
    # GossipStatus decode (0x5aabd20) + error helpers
    0x5AABD20, 0x59DD7B0, 0x4F0B440,
    0x5826F50, 0x5822710, 0x5822700, 0x4F3A610, 0x4F39140, 0x5BBC210, 0x5C54800,
    0x4E62C00, 0x4E880E0, 0x4F99E70, 0x5403600, 0x542CB90, 0x5822850, 0x5963650,
    0x59680A0, 0x5AAA630, 0x5AD1040,
    0x4C93C20, 0x4CBD730, 0x4D58320, 0x4DE6210, 0x4DE6670, 0x4DE66A0, 0x4E05550, 0x4E055D0, 0x4E05700, 0x4E62C00, 0x4E880E0, 0x4EC4A60, 0x4ECABA0, 0x4ECACB0, 0x4F3A610, 0x4F3AC90, 0x4F99E70, 0x4FA4110, 0x4FB64C0, 0x4FB65F0, 0x515D170, 0x51FFAA0, 0x51FFDE0, 0x5200490, 0x5200810, 0x5201150, 0x52014F0, 0x53EF680, 0x5403600, 0x542C7D0, 0x57BF390, 0x580BBF0, 0x5821250, 0x5821F30, 0x58220E0, 0x58221E0, 0x5822260, 0x5822370, 0x58223A0, 0x58223D0, 0x58225C0, 0x5822700, 0x5822910, 0x5822B90, 0x58251A0, 0x58263C0, 0x58265D0, 0x58267A0, 0x5826F50, 0x58272E0, 0x58275B0, 0x5829210, 0x58292C0, 0x59621C0, 0x5963650, 0x5963A10, 0x59668D0, 0x5966A30, 0x5967060, 0x5967290, 0x5967F70, 0x59681D0, 0x5AA9710, 0x5AA9850, 0x5AAA630, 0x5AAA810, 0x5AAAC40, 0x5AD1040, 0x5B56E10, 0x5B56F70,
}
N.REAL |= RPC_EXTRA

LIMIT = V.STREAM_LIMIT
HEADER = S.HEADER

# 6 single-byte / minimal instruction .text controls covering Peers, GossipStatus,
# ClientBlocks long certificates (QC & TC), and ClientBlocks block timestamps.
CONTROLS = [
    ("peers_dedup_polarity", 0x4DE6322, "741c", "751c"),
    ("status_inner_option_budget", 0x5AABDDB, "4c8d4e01", "4c8d4e02"),
    ("nanoseconds_limit", 0x4ECE978, "81fdff933577", "81fdfe933577"),
    ("leap_second_polarity", 0x4ECE9A3, "0f93c2", "0f92c2"),
    ("quorum_insertion", 0x53FEDF4, "7989", "7889"),
    ("timeout_merge", 0x541C3C4, "480f49d5", "480f48d5"),
]


def peer_row(ip4, is_val, val):
    return b"\x00" + bytes(ip4) + bytes([1 if is_val else 0]) + v(val)


def peers_body(rows):
    return b"\x01" + v(len(rows)) + b"".join(rows)


def status_body(opt):
    if opt is None:
        return b"\x02\x00"
    hh, lh, (hv, hr), lcr = opt
    tail = b"\x00" if lcr is None else b"\x01" + v(lcr)
    return b"\x02\x01" + v(hh) + v(lh) + v(hv) + v(hr) + tail


def cb_ok(clients):
    return b"\x00\x00" + v(len(clients)) + b"".join(clients)


def cases():
    # --- 1. Peers ---
    yield "peers-empty", peers_body([]), LIMIT
    yield "peers-single", peers_body([peer_row((10, 0, 0, 1), True, 42)]), LIMIT
    yield "peers-unsorted-3", peers_body([
        peer_row((192, 168, 1, 5), False, 300),
        peer_row((10, 0, 0, 2), True, 100),
        peer_row((172, 16, 0, 9), False, 200),
    ]), LIMIT
    yield "peers-dup-last-wins", peers_body([
        peer_row((10, 0, 0, 2), True, 10),
        peer_row((10, 0, 0, 1), False, 20),
        peer_row((10, 0, 0, 2), False, 99),
        peer_row((10, 0, 0, 1), True, 88),
    ]), LIMIT
    p21 = [peer_row((10, (i * 37) % 256, (i * 13) % 256, i + 1), (i % 2) == 0, 1000 + i) for i in range(21)]
    yield "peers-21-long-sort", peers_body(p21), LIMIT
    p65 = [peer_row((10, (i * 73) % 256, (i * 19) % 256, (i % 250) + 1), (i % 3) == 0, 5000 + i) for i in range(65)]
    yield "peers-65-tree", peers_body(p65), LIMIT
    yield "peers-nonminimal-varint", b"\x01\xfb\x01\x00\xfb\x00\x00\x0a\x00\x00\x07\x01\xfc\x2a\x00\x00\x00", LIMIT
    yield "peers-bad-node-ip-tag", b"\x01\x01\x01\x0a\x00\x00\x01\x00\x01", LIMIT
    yield "peers-bad-bool", b"\x01\x01\x00\x0a\x00\x00\x01\x02\x01", LIMIT
    yield "peers-truncated", b"\x01\x01\x00\x0a\x00", LIMIT
    yield "peers-over-limit", peers_body([peer_row((10, 0, 0, 1), True, 1)]), 20

    # --- 2. GossipStatus ---
    yield "status-none", status_body(None), LIMIT
    yield "status-some-no-round", status_body((0, 123, (1, 0), None)), LIMIT
    yield "status-some-with-round", status_body((1000, 99999, (7, 50000), 123456)), LIMIT
    yield "status-some-max-u64", status_body(((1 << 64) - 1, (1 << 64) - 2, ((1 << 64) - 3, (1 << 64) - 4), (1 << 64) - 5)), LIMIT
    yield "status-nonminimal-varint", b"\x02\x01\xfb\x05\x00\xfb\x06\x00\xfb\x01\x00\xfb\x02\x00\x01\xfb\x09\x00", LIMIT
    yield "status-bad-outer-option", b"\x02\x02", LIMIT
    yield "status-bad-inner-option", b"\x02\x01\x00\x01\x01\x00\x02", LIMIT
    yield "status-truncated", b"\x02\x01\x00\x01", LIMIT
    yield "status-over-limit", status_body((1, 2, (3, 4), 5)), 30

    # --- 3. ClientBlocks: errors + long certificates + timestamps ---
    yield "cb-err-peer-only", b"\x00\x01\x00", LIMIT
    yield "cb-err-invalid-range", b"\x00\x01\x01" + v(10) + v(5), LIMIT
    yield "cb-err-range-too-large", b"\x00\x01\x02", LIMIT
    yield "cb-err-rate-limited", b"\x00\x01\x03", LIMIT
    yield "cb-err-no-blocks", b"\x00\x01\x04", LIMIT
    yield "cb-err-round-too-small", b"\x00\x01\x05" + v(3) + v(10), LIMIT
    yield "cb-err-round-too-large", b"\x00\x01\x06" + v(99) + v(50), LIMIT
    yield "cb-err-bad-variant", b"\x00\x01\x07", LIMIT
    yield "resp-bad-variant", b"\x03", LIMIT

    cert_specs = [
        ("qc-4", "qc", list(range(4))),
        ("qc-20", "qc", list(range(20))),
        ("qc-21", "qc", list(range(21))),
        ("qc-21-same", "qc", [0] * 21),
        ("qc-64", "qc", list(range(64))),
        ("qc-65", "qc", list(range(65))),
        ("qc-70-keeps-64", "qc", list(range(64)) + [5, 9, 9, 63, 0, 5]),
        ("qc-70-keeps-65", "qc", list(range(65)) + [5, 9, 9, 64, 0]),
        ("qc-129", "qc", list(range(129))),
        ("tc-21", "tc", list(range(21))),
        ("tc-65", "tc", list(range(65))),
        ("optional-65", "optional", list(range(65))),
    ]
    for label, kind, order in cert_specs:
        c = HEADER + S.parent(kind, order) + b"\x00\x00"
        yield f"cb-{label}", cb_ok([c]), LIMIT
    proof65 = b"\x01" + HEADER + S.parent("qc", [0]) + S.certificate(S.votes(list(range(65)), False))
    yield "cb-proof-65", cb_ok([HEADER + S.parent("qc", []) + proof65 + b"\x00"]), LIMIT
    c_qc21 = HEADER + S.parent("qc", list(range(21))) + b"\x00\x00"
    c_tc65 = HEADER + S.parent("tc", list(range(65))) + b"\x00\x00"
    yield "cb-multi-qc21-tc65", cb_ok([c_qc21, c_tc65]), LIMIT

    time_specs = [
        ("time-ok-max-ns", 0, 999_999_999),
        ("time-bad-ns-1e9", 0, 1_000_000_000),
        ("time-ok-leap-59", 59, 1_999_999_999),
        ("time-bad-leap-59", 59, 2_000_000_000),
        ("time-ok-first-sec", S.FIRST, 0),
        ("time-bad-before-first", S.FIRST - 1, 0),
        ("time-ok-last-sec", S.LAST, 1_999_999_999),
        ("time-bad-after-last", S.LAST + 1, 0),
    ]
    for label, secs, nsecs in time_specs:
        hdr = HEADER[:-2] + S.zigzag(secs) + v(nsecs)
        c = hdr + S.parent("qc", []) + b"\x00\x00"
        yield f"cb-{label}", cb_ok([c]), LIMIT
    inner_bad = HEADER[:-2] + S.zigzag(1) + v(1_000_000_000)
    proof_bad = b"\x01" + inner_bad + S.parent("qc", []) + S.certificate()
    yield "cb-proof-time-bad", cb_ok([HEADER + S.parent("qc", []) + proof_bad + b"\x00"]), LIMIT


def describe_ok(n):
    tag = n.m.memory.read(N.OUT, 8)
    if tag == 0:
        return "status:some:none"
    if tag == 1:
        return "status:some:%d" % n.m.memory.read(N.OUT + 8, 8)
    if tag == 2:
        return "status:none"
    if tag == 3:
        res_tag = n.m.memory.read(N.OUT + 8, 8)
        if res_tag == 0:
            return "cb:ok:%d" % n.m.memory.read(N.OUT + 32, 8)
        return "cb:err:%d" % n.m.memory.read(N.OUT + 16, 1)
    if tag == 4:
        return "peers"
    raise X.Halt(f"unexpected Result tag {tag}")


def observe(image, body, limit, patches=None):
    n = S.Native(image, patches)
    charged, left = n.codec(N.RESPONSE_READ, body, limit)
    seen = set(n.m.seen)
    tag = n.m.memory.read(N.OUT, 8)
    if tag == 5:
        return (charged, left, n.error(N.OUT + 8), "-"), seen
    result = describe_ok(n)
    encoded = n.encode(N.RESPONSE_WRITE, N.OUT).hex()
    seen |= n.m.seen
    second = S.Native(image, patches)
    second.decode(N.RESPONSE_READ, bytes.fromhex(encoded), LIMIT)
    if second.m.memory.read(N.OUT, 8) == 5:
        raise X.Halt("written value rejected on re-decode")
    if describe_ok(second) != result or second.encode(N.RESPONSE_WRITE, N.OUT).hex() != encoded:
        raise X.Halt("written value not stable")
    seen |= second.m.seen
    return (charged, left, result, encoded), seen


def run_all(image, patches=None):
    rows, seen = [], set()
    for name, body, limit in cases():
        try:
            row, visited = observe(image, body, limit, patches)
            seen |= visited
        except X.Halt as error:
            if patches is None:
                raise
            row = ("halt", str(error), "-", "-")
        if row[-1] == body.hex():
            row = (*row[:-1], "=")
        rows.append("\t".join(map(str, (name, body.hex(), limit, *row))))
    return rows, seen


def run_controls(image, baseline_rows):
    out = []
    for name, va, old_hex, new_hex in CONTROLS:
        old, new = bytes.fromhex(old_hex), bytes.fromhex(new_hex)
        off = image.offset(va)
        if image.blob[off:off + len(old)] != old:
            raise X.EvidenceError(f"control {name} bytes mismatch at {va:#x}")
        patches = {va + i: b for i, b in enumerate(new)}
        patched_rows, _ = run_all(image, patches)
        changed = sum(a != b for a, b in zip(baseline_rows, patched_rows))
        if changed == 0:
            raise X.EvidenceError(f"control {name} changed 0 rows")
        out.append({
            "name": name,
            "va": f"{va:#x}",
            "original": old_hex,
            "patched": new_hex,
            "changed_rows": changed,
        })
    return out


def format_vectors(rows):
    return "case\tinput\tlimit\tcharged\tleft\tresult\tencoded\n" + "\n".join(rows) + "\n"


def format_fdes(image, seen):
    header = "start\tend\tsize\tbody_sha256\n"
    entries = {entry for entry in N.REAL if entry in seen}
    lines = [
        f"{start:#x}\t{end:#x}\t{end - start}\t{digest}"
        for start, end, digest in N.fde_rows(image, entries)
    ]
    return header + "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    image = X.load_image()
    rows, seen = run_all(image)
    vec_text = format_vectors(rows)
    fde_text = format_fdes(image, seen)

    if args.write:
        ctrls = run_controls(image, rows)
        (HERE / "vectors.tsv").write_text(vec_text, encoding="utf-8")
        (HERE / "fdes.tsv").write_text(fde_text, encoding="utf-8")
        (HERE / "controls.json").write_text(json.dumps(ctrls, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote {len(rows)} vectors, {len(fde_text.splitlines()) - 1} FDEs, {len(ctrls)} controls")
        return

    if (HERE / "vectors.tsv").read_text(encoding="utf-8") != vec_text:
        raise SystemExit("FAIL: vectors.tsv mismatch")
    if (HERE / "fdes.tsv").read_text(encoding="utf-8") != fde_text:
        raise SystemExit("FAIL: fdes.tsv mismatch")
    if args.self_test:
        ctrls = run_controls(image, rows)
        expected = json.loads((HERE / "controls.json").read_text(encoding="utf-8"))
        if ctrls != expected:
            raise SystemExit(f"FAIL: controls.json mismatch:\n{ctrls}\nvs\n{expected}")
        print(f"PASS: {len(rows)} vectors, {len(fde_text.splitlines()) - 1} FDEs, {len(ctrls)}/{len(ctrls)} controls verified")
    else:
        print(f"PASS: {len(rows)} vectors, {len(fde_text.splitlines()) - 1} FDEs verified")


if __name__ == "__main__":
    main()

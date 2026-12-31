#!/usr/bin/env python3
"""RE-012 #3911: replay the #115 listener frame writer 0x2b7a290 with scripted poll_write results.

0x2b7a290 is the listener instantiation of the `write_timed` poll with the body write inlined
(RE-012-node115-tcp-write-polls). It takes the same 0x318-byte future as the RPC shell 0x5ab6ce0
(delay tag, f64 seconds, stream, payload pointer and length, state at +0x310). The pinned node #115
bytes are interpreted offline by tools/x86_115.py; the binary is never executed.

Run as #115 code: 0x2b7a290, its listener drop/timer copies and timeout error builder, the shared
Instant subtraction 0x5c84210, 0x5cf1ce0 and both LZ4 compressors with their callees. Scripted
boundaries are the same as in the sibling writer packet (RE-012-i3911-frame-writer-replay), whose
Run class, case list and payload generator are imported unchanged; the listener's own copies of the
io/length/format error converters (0x2a026d0, 0x2a02640, 0x2a02000, 0x2a02070) are scripted with the
same hooks. Each listener copy is paired with the RPC copy of the same FDE length (checked).

    python3 verify.py               # replay, compare with vectors.tsv, records.json and the RPC writer vectors
    python3 verify.py --self-test   # also require every listener byte-patch control to change the observations
    python3 verify.py --write       # rewrite the retained copies
"""

import hashlib
import importlib.util
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as X  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "frame_writer_replay", HERE.parent / "RE-012-i3911-frame-writer-replay" / "verify.py")
W = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(W)
R = W.R

LISTENER = 0x2B7A290
# Listener copy -> RPC copy with the same role (same FDE length; role taken from the call site).
PAIRS = {
    0x2AC5520: 0x5A59590,  # write_body future drop (called on rbx+0x28, the inlined body future)
    0x231E050: 0x5963A10,
    0x2A9E950: 0x5A423A0,
    0x2AAA460: 0x5A47700,
    0x2AAAC50: 0x5A47A00,
    0x2ABC7E0: 0x5A52490,
    0x2B41590: 0x5AA9050,  # timeout error builder (template 0x4326d0)
    0x2A02640: 0x4ECE720,  # u32 length error (scripted)
    0x2A026D0: 0x4ECE740,  # io::Error -> error (scripted)
    0x2A02000: 0x4ECE230,  # formatted String -> error (scripted)
    0x2A02070: 0x4ECE1F0,  # static str -> error (scripted, must not be reached)
}
SCRIPTED = {0x2A02640, 0x2A026D0, 0x2A02000, 0x2A02070}
SHARED_REAL = {0x5C84210, 0x5CF1CE0, 0x477E950, 0x477F040, 0x477E5C0, 0x477E7C0, 0x477F750}
REAL = {LISTENER} | (set(PAIRS) - SCRIPTED) | SHARED_REAL

CONTROLS = [
    ("compress_size_threshold", [(0x2B7A2E1, "01040000", "00040000")]),   # cmp r13,0x401 -> 0x400
    ("port_exclusion_base", [(0x2B7A2E9, "60f0ffff", "61f0ffff")]),       # 4000 -> 3999 window base
    ("requested_charge", [(0x2B7AF90, "f048014a10", "f048294a10")]),     # lock add -> lock sub
    ("write_zero_kind", [(0x2B7AFB7, "17", "15")]),                       # WriteZero (23) -> 21
    ("header_marker_store", [(0x2B7A758, "44887804", "c6400400")]),      # marker byte forced to 0
    ("chunk_size", [(0x2B7A7D1, "00093d00", "04000000")]),               # 4,000,000-byte chunks -> 4
    ("pending_code", [(0x2B7B030, "75", "eb")]),                          # Pending no longer suspends
]


def _strict_object_pairs_223_0204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def check_pairs(image):
    rows = []
    for copy, base in sorted(PAIRS.items()):
        a, b = image.exact_fde(copy), image.exact_fde(base)
        if a[0] != copy or b[0] != base or a[1] - a[0] != b[1] - b[0]:
            raise X.EvidenceError("listener copy %#x and %#x differ in extent" % (copy, base))
        rows.append({"listener": "%#x" % copy, "rpc": "%#x" % base, "bytes": a[1] - a[0],
                     "scripted": copy in SCRIPTED})
    return rows


class ListenerRun(W.Run):
    def setup(self):
        super().setup()
        m = self.m
        m.real = frozenset(REAL)
        m.calls = {W.POLL_WRITE: self.poll_write, W.INSTANT_NOW: self.now, 0x2A026D0: self.io_to_error,
                   0x2A02640: self.len_to_error, 0x2A02000: self.format_to_error,
                   0x2A02070: self.unexpected("static str error")}

    def poll(self, events, elapse):
        self.events = list(events)
        self.elapse = elapse
        self.offered = []
        before = self.m.memory.read(W.TRAFFIC + 0x10, 8)
        rax = self.m.run(LISTENER, {X.RDI: W.REC, X.RSI: W.CX})
        if self.events:
            raise X.Halt("poll left scripted writes unconsumed: %r" % self.events)
        rdx = self.m.regs[X.RDX]
        requested = self.m.memory.read(W.TRAFFIC + 0x10, 8) - before
        state = self.m.memory.read(W.REC + W.STATE, 1)
        if rax & 1:
            return {"status": "P", "state": state, "writes": self.offered, "requested": requested, "result": None}
        if rdx == 0:
            result = ("ok",)
        else:
            result = ("err",) + tuple(str(x) for x in self.errors.get(rdx, ("unknown", hex(rdx))))
        return {"status": "R", "state": state, "writes": self.offered, "requested": requested, "result": result}


class LargePayload:
    """Place the payload in the bump region so frames above one 4,000,000-byte chunk fit."""

    formats = 0

    def format(self, m):
        # Counted so that a progress or warning line on the multi-chunk path would show up.
        self.formats += 1
        super().format(m)

    def setup(self):
        data = self.case["payload"]
        self.case = dict(self.case, payload=b"")
        super().setup()
        addr = self.alloc(len(data))
        self.m.memory.put_bytes(addr, data)
        self.m.memory.write(W.REC + 0x18, 8, addr)
        self.m.memory.write(W.REC + 0x20, 8, len(data))


class LargeListenerRun(LargePayload, ListenerRun):
    pass


class LargeRpcRun(LargePayload, W.Run):
    pass


BIG_HEAP = 0x1400000  # 20 MiB: payload, wire buffer and Vec slack for a two-chunk frame
CHUNK = 4_000_000
# Raw frames on port 3998 (never compressed), so the wire is the 5-byte prefix plus the payload.
CHUNK_CASES = [
    ("one_chunk_exact", CHUNK - 5, 3998, None, "%d" % CHUNK),
    ("two_chunks_one_byte", CHUNK - 4, 3998, None, "%d;1" % CHUNK),
    ("two_chunks_whole", CHUNK, 3998, None, "%d;5" % CHUNK),
    ("two_chunks_short", CHUNK, 3998, None, "%d;1;p|p|4;1" % (CHUNK - 1)),
    ("two_chunks_pending_between", CHUNK, 3998, None, "%d;p|5" % CHUNK),
    ("second_chunk_timeout", CHUNK, 3998, 2.0, "%d;p|Tp" % CHUNK),
    ("second_chunk_write_zero", CHUNK, 3998, None, "%d;0" % CHUNK),
    ("second_chunk_io_error", CHUNK, 3998, None, "%d;x" % CHUNK),
]


def run_case(image, case, patches=None, cls=None):
    name, size, port, seconds, script = case
    data = W.payload(size, len(name))
    run = (cls or ListenerRun)(image, {"payload": data, "port": port, "seconds": seconds}, patches)
    polls = []
    for events, elapse in W.parse_script(script):
        polls.append(run.poll(events, elapse))
        if polls[-1]["status"] == "R":
            break
    return {
        "case": name, "size": size, "port": port, "seconds": seconds, "script": script,
        "payload_sha256": hashlib.sha256(data).hexdigest(), "polls": polls,
        "written_sha256": hashlib.sha256(bytes(run.written)).hexdigest(), "written_len": len(run.written),
        "written_hex": bytes(run.written).hex(), "observer": run.observer,
        "durations": run.durations, "timer_polls": run.timer_polls, "frees": sorted(run.frees),
        "seen": run.m.seen,
    }


def chunk_case(image, case, cls, patches=None):
    """Two-chunk frames: record the written bytes by length, head, digest and equality with the raw frame."""
    name, size, port, seconds, script = case
    data = W.payload(size, len(name))
    saved = X.HEAP_SIZE
    X.HEAP_SIZE = BIG_HEAP
    try:
        run = cls(image, {"payload": data, "port": port, "seconds": seconds}, patches)
        polls = []
        for events, elapse in W.parse_script(script):
            polls.append(run.poll(events, elapse))
            if polls[-1]["status"] == "R":
                break
    finally:
        X.HEAP_SIZE = saved
    frame = len(data).to_bytes(4, "big") + b"\x00" + data
    written = bytes(run.written)
    return {
        "case": name, "size": size, "port": port, "seconds": seconds, "script": script,
        "polls": polls, "written_len": len(written), "written_head_hex": written[:16].hex(),
        "written_is_frame_prefix": frame.startswith(written), "written_sha256": hashlib.sha256(written).hexdigest(),
        "observer": run.observer, "durations": run.durations, "timer_polls": run.timer_polls,
        "formats": run.formats, "frees": sorted(run.frees), "seen": run.m.seen,
    }


def observations(image, patches=None):
    out = []
    for case in W.CASES:
        try:
            out.append(run_case(image, case, patches))
        except (X.Halt, X.Panicked, X.EvidenceError) as error:
            out.append({"case": case[0], "halt": str(error)})
    return out


def comparable(rows):
    # "state" is the future's state byte; the listener and RPC futures number their states differently.
    return [{k: v for k, v in r.items() if k != "seen"} for r in rows]


def without_state(rows):
    return [dict(r, polls=[{k: v for k, v in p.items() if k != "state"} for p in r["polls"]]) for r in rows]


def chunk_tsv_rows(records):
    """Like the writer vectors, with the accepted bytes given as a prefix length of the raw frame."""
    rows = ["case\tsize\tport\tseconds\tscript\tpolls\tresult_hex\twritten_frame_prefix\tobserver"]
    for rec in records:
        polls = ",".join("%s:%s:%d" % (p["status"], "+".join(map(str, p["writes"])), p["requested"])
                         for p in rec["polls"])
        result = rec["polls"][-1]["result"]
        result = "pending" if result is None else "\x1f".join(result)
        rows.append("\t".join([rec["case"], str(rec["size"]), str(rec["port"]),
                               "" if rec["seconds"] is None else repr(rec["seconds"]), rec["script"], polls,
                               result.encode().hex(), str(rec["written_len"]), ""]))
    return "\n".join(rows) + "\n"


def main():
    image = X.load_image()
    pairs = check_pairs(image)
    rows = observations(image)
    halted = [r for r in rows if "halt" in r]
    for r in halted:
        print("HALT", r["case"], r["halt"])
    if halted:
        raise SystemExit(1)
    seen = set().union(*(r["seen"] for r in rows))
    start, end = image.exact_fde(LISTENER)
    listing = R.linear(image, start, end)
    coverage = {"%#x" % LISTENER: {"end": "%#x" % end, "bytes": end - start, "instructions": len(listing),
                                   "instructions_executed": sum(1 for x in listing if x in seen)}}
    records = comparable(rows)
    tsv = W.tsv_rows(records)

    # Cross-check with the RPC writer (shell 0x5ab6ce0 -> body 0x5ab5be0) on the same scripts.
    rpc_tsv = (HERE.parent / "RE-012-i3911-frame-writer-replay" / "vectors.tsv").read_text()
    rpc_cases = json.loads((HERE.parent / "RE-012-i3911-frame-writer-replay" / "records.json").read_text())["cases"]
    mine = without_state(json.loads(json.dumps(records)))
    theirs = without_state(rpc_cases)
    differing = [a["case"] for a, b in zip(mine, theirs) if a != b]
    if len(mine) != len(theirs):
        differing.append("case count")
    cross = {"vectors_tsv_equal": tsv == rpc_tsv, "cases_differing_outside_state": differing,
             "rpc_vectors_sha256": hashlib.sha256(rpc_tsv.encode()).hexdigest()}
    print("listener vs RPC writer: vectors.tsv equal=%s, cases differing outside state bytes=%d"
          % (cross["vectors_tsv_equal"], len(differing)))

    # Frames above one chunk, on both writers.
    chunk_rows, chunk_halts = [], []
    for case in CHUNK_CASES:
        pair = {}
        for label, cls in (("listener", LargeListenerRun), ("rpc", LargeRpcRun)):
            try:
                pair[label] = chunk_case(image, case, cls)
            except (X.Halt, X.Panicked, X.EvidenceError) as error:
                chunk_halts.append("%s %s: %s" % (case[0], label, error))
        if len(pair) == 2:
            seen |= pair["listener"]["seen"]
            a, b = (comparable([pair[k]])[0] for k in ("listener", "rpc"))
            if without_state([a]) != without_state([b]):
                chunk_halts.append("%s: listener and RPC writers differ" % case[0])
            if not a["written_is_frame_prefix"]:
                chunk_halts.append("%s: written bytes are not a prefix of the raw frame" % case[0])
            chunk_rows.append(a)
    for line in chunk_halts:
        print("HALT", line)
    if chunk_halts:
        raise SystemExit(1)
    coverage["%#x" % LISTENER]["instructions_executed"] = sum(1 for x in listing if x in seen)
    chunk_tsv = chunk_tsv_rows(chunk_rows)
    print("chunk cases=%d (listener == RPC writer for each)" % len(chunk_rows))

    controls = []
    if "--self-test" in sys.argv or "--write" in sys.argv:
        for name, sites in CONTROLS:
            patches = {}
            for va, old, new in sites:
                old_b, new_b = bytes.fromhex(old), bytes.fromhex(new)
                at = image.offset(va)
                if image.blob[at:at + len(old_b)] != old_b:
                    raise SystemExit("control %s: bytes at %#x are %s" % (name, va, image.blob[at:at + len(old_b)].hex()))
                patches.update({va + i: b for i, b in enumerate(new_b)})
            mutated = comparable(observations(image, patches))
            changed = [b["case"] for b, m in zip(records, mutated) if b != m]
            controls.append({"name": name, "sites": [{"va": "%#x" % va, "old": o, "new": n} for va, o, n in sites],
                             "changed_cases": changed})
            print("control %-26s changed %d/%d cases" % (name, len(changed), len(records)))
            if not changed:
                raise SystemExit("control %s changed nothing" % name)
    doc = {
        "target": {"path": "artifacts/node/115/hl-node", "sha256": X.SHA256},
        "entry": "%#x" % LISTENER,
        "coverage": coverage,
        "pairs": pairs,
        "real_functions": ["%#x" % va for va in sorted(REAL)],
        "scripted_boundaries": {"direct": ["%#x" % va for va in sorted({W.POLL_WRITE, W.INSTANT_NOW} | SCRIPTED)],
                                "slots": {"%#x" % s: "%#x" % t for s, t in sorted(W.SLOT_TARGETS.items())}},
        "cases": records,
        "rpc_cross_check": cross,
        "chunk_cases": chunk_rows,
        "chunk_vectors_sha256": hashlib.sha256(chunk_tsv.encode()).hexdigest(),
        "controls": controls,
        "vectors_sha256": hashlib.sha256(tsv.encode()).hexdigest(),
    }
    text = json.dumps(doc, indent=1, sort_keys=True) + "\n"
    if "--write" in sys.argv:
        (HERE / "vectors.tsv").write_text(tsv)
        (HERE / "chunks.tsv").write_text(chunk_tsv)
        (HERE / "records.json").write_text(text)
    else:
        if (HERE / "vectors.tsv").read_text() != tsv:
            raise SystemExit("vectors.tsv differs from the replay")
        if (HERE / "chunks.tsv").read_text() != chunk_tsv:
            raise SystemExit("chunks.tsv differs from the replay")
        retained = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_223_0204)
        if retained["chunk_cases"] != json.loads(json.dumps(chunk_rows)):
            raise SystemExit("records.json chunk cases differ from the replay")
        if retained["cases"] != json.loads(json.dumps(records)):
            raise SystemExit("records.json cases differ from the replay")
        if retained["rpc_cross_check"] != json.loads(json.dumps(cross)):
            raise SystemExit("records.json RPC cross-check differs")
        if controls and retained["controls"] != controls:
            raise SystemExit("records.json controls differ")
    for name, c in coverage.items():
        print("%s executed %d/%d instructions" % (name, c["instructions_executed"], c["instructions"]))
    print("cases=%d controls=%d vectors_sha256=%s" % (len(records), len(controls), doc["vectors_sha256"]))


if __name__ == "__main__":
    main()

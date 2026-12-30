#!/usr/bin/env python3
"""RE-012 #3911: follow the #115 validator RPC exchange 0x59f73d0 past the client result to its
teardown of the client it owns (0x59f8836..0x59f8861), for every case of
RE-012-i3911-client-read-replay.

The earlier replay stopped at the first consumer of the client result. Here the anyhow Display call
0x1456ae0 is a scripted boundary (it returns Ok and leaves the message empty) and the error's drop
through its vtable is scripted, so error cases run on to the exchange-level error slot 0x64ebf90.
Everything else is the earlier harness: 0x59f73d0, Client::write 0x5ab2e60, the frame writer and the
frame reader 0x5ab4390 run as #115 code from the pinned bytes (tools/x86_115.py); the binary is
never executed.

Recorded per case: the result, the over-limit line sent to 0x150b310, whether the stream drop
0x5a50650 ran on the client at future +0x1d10 and the tag it saw, and whether the description
buffer (+0x1da8 capacity, +0x1db0 pointer) was freed.

    python3 verify.py               # replay, compare with vectors.tsv and records.json
    python3 verify.py --self-test   # also require every byte-patch control to change the observations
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
    "client_read_replay", HERE.parent / "RE-012-i3911-client-read-replay" / "verify.py")
E = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(E)

CLIENT_DROP = 0x5A50650        # drop of the exchange's Option<Stream> at future +0x1d10
FREE = 0x635DE30               # sized free behind slot 0x64df4a0
TEARDOWN = (0x59F8836, 0x59F8861)
FAKE_VTABLE = X.HEAP_BASE + 0x3F00
FAKE_ERROR_DROP = 0x7F000010   # scripted drop entry of the displayed client error


def _strict_object_pairs_218_2334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


class TeardownRun(E.ExchangeRun):
    def setup(self):
        super().setup()
        m = self.m
        self.teardown, self.displayed = [], []
        m.calls[E.ANYHOW_DISPLAY] = self.display
        m.calls[CLIENT_DROP] = self.client_drop
        m.slots[FAKE_ERROR_DROP] = self.error_drop
        m.slots[FREE] = self.free_buffer
        m.memory.write(FAKE_VTABLE, 8, FAKE_ERROR_DROP)

    def display(self, m):
        tok = m.regs[X.RDI]
        self.displayed.append([str(x) for x in self.errors.get(tok, ("unknown", hex(tok)))])
        m.memory.statics[tok] = FAKE_VTABLE
        m.regs[X.RAX] = 0

    def error_drop(self, m):
        self.teardown.append(["error drop"])

    def client_drop(self, m):
        at = m.regs[X.RDI] - E.EXFUT
        self.teardown.append(["stream drop", "%#x" % at, m.memory.read(m.regs[X.RDI], 8)])

    def free_buffer(self, m):
        if m.regs[X.RDI] and m.regs[X.RDI] == m.memory.read(E.EXFUT + E.CLIENT + 0xA0, 8):
            self.teardown.append(["description free", m.regs[X.RSI]])
        super().free(m)


def run_case(image, case, patches=None):
    name, ip, script = case
    run = TeardownRun(image, {"payload": b"", "port": 0, "seconds": 0.0, "desc": "", "disconnected": False,
                              "validator": E.VALIDATOR, "ip": ip, "request_bytes": E.REQ}, patches)
    run.decoded = None
    polls = []
    for events, elapse in E.parse_script(script or ""):
        polls.append(run.poll(events, elapse))
        if polls[-1]["status"] == "R":
            break
    seen = run.m.seen
    return {
        "case": name, "script": script,
        "status": [p["status"] for p in polls],
        "result": polls[-1]["result"] if polls else None,
        "displayed": run.displayed,
        "alerts": run.alerts,
        "teardown": run.teardown,
        "teardown_executed": all(va in seen for va in TEARDOWN),
        "tag_after": run.m.memory.read(E.EXFUT + E.CLIENT, 8),
    }


def observations(image, patches=None):
    out = []
    for case in E.CASES:
        try:
            out.append(run_case(image, case, patches))
        except (X.Halt, X.Panicked, X.EvidenceError) as error:
            out.append({"case": case[0], "halt": str(error)})
    return out


CONTROLS = [
    ("skip_stream_drop", [(0x59F883E, "74", "eb")]),                 # je -> jmp: never drop the stream
    ("skip_description_free", [(0x59F8856, "74", "eb")]),           # je -> jmp: never free the description
    ("read_invalidation", [(0x59F8762, "49c70602000000", "49c70600000000")]),  # read error leaves tag 0
]


def tsv_rows(rows):
    out = ["case\tresult\tdisplayed\talerts_hex\tstream_drop_tag\tdescription_freed\tteardown_executed"]
    for r in rows:
        result = "pending" if r["result"] is None else "\x1f".join(r["result"])
        drops = [t for t in r["teardown"] if t[0] == "stream drop"]
        if any(t[1] != "%#x" % E.CLIENT for t in drops):
            raise X.EvidenceError("%s: stream drop outside the client" % r["case"])
        out.append("\t".join([
            r["case"], result, "|".join("\x1f".join(d) for d in r["displayed"]),
            "\x1e".join(r["alerts"]).encode().hex(),
            ",".join(str(t[2]) for t in drops) or "-",
            str(sum(1 for t in r["teardown"] if t[0] == "description free")),
            str(int(r["teardown_executed"]))]))
    return "\n".join(out) + "\n"


def main():
    image = X.load_image()
    rows = observations(image)
    for r in rows:
        if "halt" in r:
            print("HALT", r["case"], r["halt"])
    if any("halt" in r for r in rows):
        raise SystemExit(1)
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
            mutated = observations(image, patches)
            changed = [b["case"] for b, m in zip(rows, mutated) if b != m]
            controls.append({"name": name, "sites": [{"va": "%#x" % va, "old": o, "new": n} for va, o, n in sites],
                             "changed_cases": changed})
            print("control %-24s changed %d/%d cases" % (name, len(changed), len(rows)))
            if not changed:
                raise SystemExit("control %s changed nothing" % name)
    tsv = tsv_rows(rows)
    doc = {
        "target": {"path": "artifacts/node/115/hl-node", "sha256": X.SHA256},
        "entry": "%#x" % E.EXCHANGE,
        "teardown": ["%#x" % va for va in TEARDOWN],
        "scripted_beyond_client_read_replay": {
            "%#x" % E.ANYHOW_DISPLAY: "anyhow Display of the client error: returns Ok, empty message",
            "%#x" % FAKE_ERROR_DROP: "vtable drop of the displayed client error (placeholder address)",
            "%#x" % CLIENT_DROP: "drop of the exchange's Option<Stream>, recorded with its tag",
            "%#x" % FREE: "sized free, recorded when it frees the client description"},
        "cases": rows,
        "controls": controls,
        "vectors_sha256": hashlib.sha256(tsv.encode()).hexdigest(),
    }
    text = json.dumps(doc, indent=1, sort_keys=True) + "\n"
    if "--write" in sys.argv:
        (HERE / "vectors.tsv").write_text(tsv)
        (HERE / "records.json").write_text(text)
    else:
        if (HERE / "vectors.tsv").read_text() != tsv:
            raise SystemExit("vectors.tsv differs from the replay")
        retained = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_218_2334)
        if retained["cases"] != json.loads(json.dumps(rows)):
            raise SystemExit("records.json cases differ from the replay")
        if controls and retained["controls"] != controls:
            raise SystemExit("records.json controls differ")
    print(tsv, end="")
    print("cases=%d controls=%d vectors_sha256=%s" % (len(rows), len(controls), doc["vectors_sha256"]))


if __name__ == "__main__":
    main()

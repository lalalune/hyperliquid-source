#!/usr/bin/env python3
"""RE-012 #3911: run the #115 validator RPC exchange 0x59f73d0 to its Ready output, through the
consensus outcome code after the client teardown: the result conversion (slot 0x64ebb80), the
exchange-level error Display 0x5aa86a0 (slot 0x64ebf90), the timeout error, the clocked
`Peer timed out` / `Peer response` records under the node lock (`lock cmpxchg` at 0x59f8a8a,
0x59f8b17, 0x59f8d0e, 0x59f8e13) and the output written at 0x59f8e75..0x59f8ebd.

The harness is RE-012-i3911-rpc-exchange-teardown (which reuses RE-012-i3911-client-read-replay).
Additional #115 code run here: 0x5aa86a0 (error Display) with core::fmt::write scripted as a
renderer of the observed template. Additional scripted boundaries, inputs recorded:
- 0x4fae2f0 (slot 0x64ebb80, response conversion): returns a vector of N 0x1b0-byte elements
  whose last 32 bytes are (i+1)*32, or the niche 0x8000000000000000;
- 0x1456ae0 (anyhow Display): writes a harness placeholder `<client error ...>` into the String;
- 0x4e40220 / 0x4e3dda0 (record writers, owned by RE-008-node115-clocked-consensus-records):
  record the record fields and the lock byte;
- 0x5a411d0 (drop of the timed inner future): recorded, execution continues.
The binary is never executed.

    python3 verify.py               # replay, compare with vectors.tsv and records.json
    python3 verify.py --self-test   # also require every byte-patch control to change the observations
    python3 verify.py --write       # rewrite the retained copies
"""

import hashlib
import importlib.util
import json
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as X  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "rpc_exchange_teardown", HERE.parent / "RE-012-i3911-rpc-exchange-teardown" / "verify.py")
T = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(T)
E = T.E

ERROR_DISPLAY = 0x5AA86A0      # behind slot 0x64ebf90: Display of the exchange error enum
CONVERT = 0x4FAE2F0            # behind slot 0x64ebb80: response conversion (scripted)
PEER_TIMED_OUT = 0x4E40220     # 80-byte record writer, "Peer timed out"
PEER_RESPONSE = 0x4E3DDA0      # record writer, "Peer response"
OUT = X.HEAP_BASE + 0x2E00     # rdi of the exchange poll: the Ready output
LOCK_BYTE = E.LOCKED + 0x10    # parking_lot RawMutex byte of the node lock
ELEMENT = 0x1B0
NICHE = 0x8000000000000000
FMT_WRITE = 0x1680500          # core::fmt::write, behind GOT slot 0x64df6f0 (scripted renderer)
STRING_WRITER = 0x64B80B8      # <String as fmt::Write> vtable
STRING_WRITE_STR = 0x59DBF00   # its write_str (vtable +0x18), scripted as an append


FMT_REF_STRING_DISPLAY = 0x4F0DF50  # <&String as Display>: rdi = &&String, Formatter::pad(ptr, len)


def _strict_object_pairs_213_2104(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


class Renderer(E.Renderer):
    def argument(self, ptr, fmt):
        if fmt == FMT_REF_STRING_DISPLAY:
            mem = self.m.memory
            s = mem.read(ptr, 8)
            return mem.bytes_at(mem.read(s + 8, 8), mem.read(s + 16, 8)).decode()
        return super().argument(ptr, fmt)


class OutcomeRun(T.TeardownRun):
    def setup(self):
        super().setup()
        m = self.m
        m.real = frozenset(set(m.real) | {ERROR_DISPLAY})
        self.records, self.converted, self.writes = [], [], []
        m.calls[E.EXCHANGE_DROP] = self.record_exchange_drop
        m.calls[PEER_TIMED_OUT] = self.peer_timed_out
        m.calls[PEER_RESPONSE] = self.peer_response
        m.slots[CONVERT] = self.convert
        self.fmt_write_target = None

    # --- scripted boundaries -------------------------------------------------
    def string_append(self, s, text):
        mem = self.m.memory
        cap, ptr, n = mem.read(s, 8), mem.read(s + 8, 8), mem.read(s + 16, 8)
        old = mem.bytes_at(ptr, n) if n else b""
        new = old + text.encode()
        buf = self.alloc(len(new))
        mem.put_bytes(buf, new)
        mem.put_bytes(s, struct.pack("<QQQ", len(new), buf, len(new)))

    def display(self, m):
        """anyhow Display: write a harness placeholder of the error into the formatter's String."""
        tok = m.regs[X.RDI]
        detail = [str(x) for x in self.errors.get(tok, ("unknown", hex(tok)))]
        self.displayed.append(detail)
        fmt = m.regs[X.RSI]
        if m.memory.read(fmt + 8, 8) != 0x64B80B8:
            raise X.EvidenceError("anyhow Display target is not the String writer")
        text = detail[-1] if detail[0] == "message" else "<client error %s>" % "/".join(detail)
        self.string_append(m.memory.read(fmt, 8), text)
        m.memory.statics[tok] = T.FAKE_VTABLE
        m.regs[X.RAX] = 0

    def fmt_write(self, m):
        out, vtable, tpl, args = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX], m.regs[X.RCX]
        if vtable != 0x64B80B8:
            raise X.EvidenceError("fmt::write target is not the String writer")
        text = self.render(tpl, args)
        self.writes.append(text)
        self.string_append(out, text)
        m.regs[X.RAX] = 0

    def render(self, tpl, args):
        renderer = Renderer.__new__(Renderer)
        renderer.image, renderer.m = self.image, self.m
        return renderer.render(tpl, args)

    def decode(self, m):
        """`Dn`: the decoder returns Ok with the niche 0x8000000000000000 in its first word."""
        if self.events and self.events[0] == ("D", "n"):
            self.events.pop(0)
            mem = m.memory
            out = m.regs[X.RDI]
            data = mem.bytes_at(m.regs[X.RSI], m.regs[X.RDX]) if m.regs[X.RDX] else b""
            desc = mem.bytes_at(m.regs[X.R9], mem.read(m.regs[X.RSP] + 8, 8)).decode()
            self.decoded = [data.hex(), m.regs[X.RCX], m.regs[X.R8] & 0xFF, desc]
            mem.write(out, 1, 0x12)
            mem.put_bytes(out + 8, struct.pack("<QQQ", NICHE, 0x5151, 0x2020))
            return
        super().decode(m)

    def write_str(self, m):
        text = m.memory.bytes_at(m.regs[X.RSI], m.regs[X.RDX]).decode() if m.regs[X.RDX] else ""
        self.writes.append(text)
        self.string_append(m.regs[X.RDI], text)
        m.regs[X.RAX] = 0

    def convert(self, m):
        mem = m.memory
        out, value, extra = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX]
        triple = struct.unpack("<QQQ", mem.bytes_at(value, 24))
        self.converted.append(["%#x" % v for v in triple] + [mem.bytes_at(extra, 40).hex()])
        mode = self.case["convert"]
        if mode == "none":
            mem.write(out, 8, NICHE)
            return
        n = int(mode)
        ptr = self.alloc(n * ELEMENT)
        for i in range(n):
            mem.put_bytes(ptr + (i + 1) * ELEMENT - 32, bytes([i + 1]) * 32)
        mem.put_bytes(out, struct.pack("<QQQ", n, ptr, n))

    def record_exchange_drop(self, m):
        self.teardown.append(["exchange drop", "%#x" % (m.regs[X.RDI] - E.EXFUT), "%#x" % (m.regs[X.RBP] & 0xFF)])

    def peer_timed_out(self, m):
        mem, rec = m.memory, m.regs[X.RDX]
        self.records.append({
            "writer": "%#x" % PEER_TIMED_OUT, "lock_object": m.regs[X.RSI] - E.LOCKED,
            "lock_byte": mem.read(LOCK_BYTE, 1),
            "label": mem.bytes_at(mem.read(rec, 8), mem.read(rec + 8, 8)).decode(),
            "validator": mem.bytes_at(rec + 0x10, 20).hex(),
            "request": mem.bytes_at(rec + 0x28, 40).hex()})

    def peer_response(self, m):
        mem, rec = m.memory, m.regs[X.RDX]
        word = mem.read(rec + 0x50, 8)
        flag = mem.read(rec + 0x58, 1)
        caller_rsp = m.regs[X.RSP] + 8
        self.records.append({
            "writer": "%#x" % PEER_RESPONSE, "lock_object": m.regs[X.RSI] - E.LOCKED,
            "lock_byte": mem.read(LOCK_BYTE, 1),
            "label": mem.bytes_at(mem.read(rec, 8), mem.read(rec + 8, 8)).decode(),
            "request": mem.bytes_at(rec + 0x10, 40).hex(),
            "validator": mem.bytes_at(rec + 0x38, 20).hex(),
            "word": "&result (rsp+0x1658)" if word == caller_rsp + 0x1658 else "%#x" % word,
            "flag": flag,
            "last_hash": mem.bytes_at(rec + 0x59, 32).hex() if flag == 1 else ""})

    # --- driver --------------------------------------------------------------
    def poll(self, events, elapse):
        self.events = list(events)
        self.elapse = elapse
        self.offered, self.reads = [], []
        mem = self.m.memory
        self.m.run(E.EXCHANGE, {X.RDI: OUT, X.RSI: E.PIN, X.RDX: E.W.CX})
        if self.events:
            raise X.Halt("poll left scripted events unconsumed: %r" % self.events)
        state = mem.read(E.EXFUT + E.STATE, 1)
        if state == 3:
            return {"status": "P"}
        if state != 1:
            raise X.Halt("exchange returned with state %d" % state)
        tag = mem.read(OUT, 1)
        words = [mem.read(OUT + 8 * i, 8) for i in range(1, 9)]
        result = {"status": "R", "tag": "%#x" % tag, "words": ["%#x" % w for w in words]}
        if tag == 0x13:
            cap, ptr, n = words[0], words[1], words[2]
            result["text"] = mem.bytes_at(ptr, n).decode() if n else ""
        return result


CASES = [(name, ip, script, "2") for name, ip, script in E.CASES] + [
    ("ok_converted_empty", E.IP, "c;w%d;r%s;D" % (E.WROTE, E.frame(E.RESP)), "0"),
    ("ok_converted_none", E.IP, "c;w%d;r%s;D" % (E.WROTE, E.frame(E.RESP)), "none"),
    ("ok_decoded_none", E.IP, "c;w%d;r%s;Dn" % (E.WROTE, E.frame(E.RESP)), "2"),
]


def run_case(image, case, patches=None):
    name, ip, script, convert = case
    run = OutcomeRun(image, {"payload": b"", "port": 0, "seconds": 0.0, "desc": "", "disconnected": False,
                             "validator": E.VALIDATOR, "ip": ip, "request_bytes": E.REQ, "convert": convert},
                     patches)
    rel = image.relative()
    if rel.get(0x64DF6F0) != FMT_WRITE or rel.get(STRING_WRITER + 0x18) != STRING_WRITE_STR:
        raise X.EvidenceError("fmt::write slot or String writer vtable resolves elsewhere")
    run.m.slots[FMT_WRITE] = run.fmt_write
    run.m.memory.statics[STRING_WRITER + 0x18] = STRING_WRITE_STR
    run.m.slots[STRING_WRITE_STR] = run.write_str
    run.decoded = None
    polls = []
    for events, elapse in E.parse_script(script or ""):
        polls.append(run.poll(events, elapse))
        if polls[-1]["status"] == "R":
            break
    if not patches:
        SEEN.update(run.m.seen)
    return {
        "case": name, "script": script, "convert": convert,
        "polls": [p["status"] for p in polls],
        "output": polls[-1] if polls and polls[-1]["status"] == "R" else None,
        "displayed": run.displayed, "fmt_writes": run.writes, "converted": run.converted,
        "records": run.records, "teardown": run.teardown,
        "lock_byte_after": run.m.memory.read(LOCK_BYTE, 1),
    }


SEEN = set()


def observations(image, patches=None):
    out = []
    for case in CASES:
        try:
            out.append(run_case(image, case, patches))
        except (X.Halt, X.Panicked, X.EvidenceError) as error:
            out.append({"case": case[0], "halt": str(error)})
    return out


CONTROLS = [
    ("timeout_tag", [(0x59F8A09, "4080fd2f", "4080fd2e")]),       # cmp bpl,0x2f -> 0x2e
    ("error_tag", [(0x59F895D, "40b513", "40b512")]),             # mov bpl,0x13 -> 0x12
    ("not_ok_flag", [(0x59F8D3D, "b202", "b203")]),               # mov dl,2 -> 3
    ("hash_flag", [(0x59F8D6F, "b201", "b203")]),                 # mov dl,1 -> 3
    ("response_unlock", [(0x59F8E0F, "31c9", "b101")]),           # xor ecx,ecx -> mov cl,1: lock stays held
]


def tsv_rows(rows):
    out = ["case\tconvert\tpolls\ttag\ttext_hex\tvec_len\trecord\trecord_word\trecord_flag\tlast_hash\t"
           "lock_during\tlock_after\texchange_drop_tag"]
    for r in rows:
        o = r["output"]
        rec = r["records"]
        if len(rec) != 1:
            raise X.EvidenceError("%s: %d records" % (r["case"], len(rec)))
        rec = rec[0]
        drops = [t for t in r["teardown"] if t[0] == "exchange drop"]
        if len(drops) != 1 or drops[0][1] != "0x1bc8":
            raise X.EvidenceError("%s: exchange drop %r" % (r["case"], drops))
        out.append("\t".join([
            r["case"], r["convert"], "".join(r["polls"]), o["tag"],
            o.get("text", "").encode().hex(),
            str(int(o["words"][2], 16)) if o["tag"] == "0x2e" else "-",
            rec["label"], rec.get("word", "-"), str(rec.get("flag", "-")), rec.get("last_hash", "") or "-",
            str(rec["lock_byte"]), str(r["lock_byte_after"]), drops[0][2]]))
    return "\n".join(out) + "\n"


def main():
    image = X.load_image()
    rows = observations(image)
    halted = [r for r in rows if "halt" in r]
    for r in halted:
        print("HALT", r["case"], r["halt"])
    if halted:
        raise SystemExit(1)
    for r in rows:
        for rec in r["records"]:
            if rec["validator"] != E.VALIDATOR.hex() or bytes.fromhex(rec["request"]) != E.REQUEST:
                raise SystemExit("%s: record validator or request differs from the future's" % r["case"])
    start, end = image.exact_fde(E.EXCHANGE)
    listing = E.linear(image, start, end)
    tail = [x for x in listing if x >= 0x59F8836]
    coverage = {"%#x" % E.EXCHANGE: {"instructions": len(listing), "executed": sum(1 for x in listing if x in SEEN),
                                     "executed_from_0x59f8836": sum(1 for x in tail if x in SEEN)}}
    print("coverage", json.dumps(coverage, sort_keys=True))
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
            print("control %-16s changed %d/%d cases" % (name, len(changed), len(rows)))
            if not changed:
                raise SystemExit("control %s changed nothing" % name)
    tsv = tsv_rows(rows)
    doc = {
        "target": {"path": "artifacts/node/115/hl-node", "sha256": X.SHA256},
        "entry": "%#x" % E.EXCHANGE,
        "real_beyond_teardown_replay": ["%#x" % ERROR_DISPLAY],
        "scripted_beyond_teardown_replay": {
            "%#x" % CONVERT: "response conversion behind slot 0x64ebb80: N elements of 0x1b0 bytes or the niche",
            "%#x" % E.ANYHOW_DISPLAY: "anyhow Display: harness placeholder text unless the error is a message",
            "%#x" % FMT_WRITE: "core::fmt::write into a String: renders the observed template",
            "%#x" % STRING_WRITE_STR: "<String as fmt::Write>::write_str: append",
            "%#x" % PEER_TIMED_OUT: "Peer timed out record writer: fields and lock byte recorded",
            "%#x" % PEER_RESPONSE: "Peer response record writer: fields and lock byte recorded",
            "%#x" % E.EXCHANGE_DROP: "drop of the timed inner future at +0x1bc8: recorded, execution continues"},
        "coverage": coverage,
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
        retained = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_213_2104)
        if retained["cases"] != json.loads(json.dumps(rows)):
            raise SystemExit("records.json cases differ from the replay")
        if controls and retained["controls"] != controls:
            raise SystemExit("records.json controls differ")
    print(tsv, end="")
    print("cases=%d controls=%d vectors_sha256=%s" % (len(rows), len(controls), doc["vectors_sha256"]))


if __name__ == "__main__":
    main()

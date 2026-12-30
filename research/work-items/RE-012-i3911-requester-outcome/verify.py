#!/usr/bin/env python3
"""RE-012 #3911: what the #115 requester future 0x5a79730 does after the peer select.

It covers the stretch from the select outcome to the channel send. The two
sources are the empty selection branch (0x5a7a4d6) and the
SelectOk::poll 0x5862980 output (0x5a7a41f..). The stretch writes the
`Rpc requester response` record through 0x4e3e230 and then sends at
0x5a7a968.

The pinned #115 bytes run offline in tools/x86_115.py. The binary is never
executed. Each case runs one slice of 0x5a79730 from a recorded entry
address with scripted registers and memory and stops at the send call
0x5a7a968 without running it. The scripted boundaries record their inputs:
- 0x5a59800 (argument r15): recorded only;
- the record writer 0x4e3e230: records its arguments, the borrowed record
  and the node lock byte at the time of the call;
- the sized free, slot 0x64df4a0 (-> 0x635de30): records (pointer, size);
- the max-level word at 0x64f01d8: 0, so the error branch at 0x5a7a835
  takes no log path.
The variant names of the consensus error tags come from the serializer jump
table 0x939740 in 0x5a72eb0. The record's Err arm reaches it through
0x59f6ce0 (RE-001-node115-clocked-writers).

    python3 verify.py               # replay, compare with vectors.tsv and records.json
    python3 verify.py --self-test   # also require every byte-patch control to change the observations
    python3 verify.py --write       # rewrite the retained copies
"""

import hashlib
import json
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as X  # noqa: E402

FUNC = 0x5A79730
SEND = 0x5A7A968          # call 0x581b6b0 with rsi = the message at rsp+0x80
WRITER = 0x4E3E230        # `Rpc requester response` record writer, called at 0x5a7a772
PRE_DROP = 0x5A59800      # called at 0x5a7a674 with r15
FREE = 0x635DE30
FREE_SLOT = 0x64DF4A0
LEVEL = 0x64F01D8
SERIALIZE_ERR, JUMP_TABLE = 0x5A72EB0, 0x939740
NICHE = 0x8000000000000000

RSP0 = X.STACK_TOP - 0x3000
STATE = X.HEAP_BASE + 0x1000      # the future: +0x38 lock owner, +0x40 channel, +0x48 Arc, +0x68 context
LOCK = X.HEAP_BASE + 0x2000       # [state+0x38]: byte +0x10 is the node lock, +0x18 goes to the writer
CHAN = X.HEAP_BASE + 0x3000       # [state+0x40]: +0x1c0 is the message counter
ARC = X.HEAP_BASE + 0x4000        # [state+0x48]: +0x10 is incremented
ITEMS = X.HEAP_BASE + 0x10000     # converted payloads, 0x1b0 bytes each
PEERS = X.HEAP_BASE + 0x8000      # producer output (+0x128 cap, +0x130 ptr)
OTHER = X.HEAP_BASE + 0x9000      # buffer at state +0xe8/+0xf0
LEFT = X.HEAP_BASE + 0xA000       # SelectOk's remaining futures (rsp+0x30/+0x38)
ERR_A = X.HEAP_BASE + 0xB000      # error payload buffers
ERR_B = X.HEAP_BASE + 0xC000
CONTEXT = bytes(range(0x90, 0xB8))  # 40 bytes at state +0x68
PRE_ARG = 0x5052455F44524F50


def _strict_object_pairs_218_2334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def item_hash(index):
    return hashlib.sha256(b"payload-%d" % index).digest()


# (name, entry, kind, parameter)
CASES = [
    ("empty_selection", 0x5A7A4D6, "empty", 0),
    ("empty_selection_spare_cap", 0x5A7A4D6, "empty", 4),
    ("response_len0", 0x5A7A48F, "ok", 0),
    ("response_len1", 0x5A7A48F, "ok", 1),
    ("response_len3", 0x5A7A48F, "ok", 3),
    ("select_err_0x10", 0x5A7A516, "err", 0x10),
    ("select_err_0x11", 0x5A7A516, "err", 0x11),
    ("select_err_0x13", 0x5A7A516, "err", 0x13),
    ("select_err_0x14", 0x5A7A516, "err", 0x14),
    ("select_err_0x20", 0x5A7A516, "err", 0x20),
]


class Run:
    def __init__(self, image, case, patches=None):
        self.image = image
        self.name, self.entry, self.kind, self.param = case
        self.m = X.Machine(image, patches)
        self.frees, self.writer, self.pre = [], None, []
        m = self.m
        rel = image.relative()
        if rel.get(FREE_SLOT) != FREE:
            raise X.EvidenceError("slot %#x resolves to %#x" % (FREE_SLOT, rel.get(FREE_SLOT, 0)))
        m.memory.statics[FREE_SLOT] = FREE
        m.memory.statics[LEVEL] = 0
        m.calls = {PRE_DROP: self.pre_drop, WRITER: self.write}
        m.slots = {FREE: self.free}

    def pre_drop(self, m):
        self.pre.append("%#x" % m.regs[X.RDI])

    def free(self, m):
        names = {PEERS: "peers", OTHER: "state_e8", LEFT: "remaining", ERR_A: "err_a", ERR_B: "err_b"}
        ptr, size = m.regs[X.RDI], m.regs[X.RSI]
        self.frees.append("%s:%d" % (names.get(ptr, "%#x" % ptr), size))

    def write(self, m):
        mem = m.memory
        rdx = m.regs[X.RDX]
        name = mem.bytes_at(mem.read(rdx, 8), mem.read(rdx + 8, 8)).decode()
        word = mem.read(rdx + 0x18, 8)
        flag = mem.read(rdx + 0x20, 1)
        rsp = m.regs[X.RSP] + 8
        self.writer = {
            "label": name,
            "context_is_state_0x68": mem.read(rdx + 0x10, 8) == STATE + 0x68,
            "flag": flag,
            "word": ("&result" if word == rsp + 0x208 else word) if flag == 2 else word,
            "last_hash": mem.bytes_at(rdx + 0x21, 32).hex() if flag == 1 else None,
            "lock_byte": mem.read(LOCK + 0x10, 1),
            "rsi_is_lock_0x18": m.regs[X.RSI] == LOCK + 0x18,
            "result_tag": mem.read(rsp + 0x208, 1),
        }

    def run(self):
        m, mem = self.m, self.m.memory
        mem.put_bytes(X.HEAP_BASE, bytes(0x20000))
        state = bytearray(0x200)
        struct.pack_into("<QQQ", state, 0x38, LOCK, CHAN, ARC)
        state[0x68:0x90] = CONTEXT
        struct.pack_into("<QQ", state, 0xE8, 7, OTHER)
        struct.pack_into("<QQ", state, 0x128, self.param if self.kind == "empty" else 0, PEERS)
        state[0x120:0x122] = b"\x01\x01"
        mem.put_bytes(STATE, bytes(state))
        mem.write(CHAN + 0x1C0, 8, 6)
        regs = {r: X.POISON for r in range(16)}
        regs[X.RSP] = RSP0
        regs[X.R13] = NICHE
        mem.write(RSP0 + 0x20, 8, STATE)
        mem.write(RSP0 + 0x28, 8, PRE_ARG)
        mem.write(RSP0 + 0x78, 8, X.HEAP_BASE + 0x5000)
        if self.kind == "empty":
            regs[X.RBX] = STATE
            regs[X.R15] = PRE_ARG   # [rsp+0x28], loaded into r15 at 0x5a7a121
        elif self.kind == "ok":
            n = self.param
            for i in range(n):
                mem.put_bytes(ITEMS + 0x1B0 * i + 0x190, item_hash(i))
            mem.put_bytes(RSP0 + 0x1E7, struct.pack("<QQQ", 9, ITEMS, n))
            mem.write(RSP0 + 0x38, 8, 2)      # remaining futures' vector capacity (none left)
            mem.write(RSP0 + 0x30, 8, LEFT)
        else:
            tag = self.param
            regs[X.RDX] = tag
            regs[X.RCX] = 5
            mem.write(RSP0 + 0x1E7, 8, 3)      # +0x88 after the copy: first capacity
            mem.write(RSP0 + 0x1EF, 8, ERR_A)  # +0x90: first pointer
            mem.write(RSP0 + 0x38, 8, 4)       # +0xa0: second capacity (tag 0x10)
            mem.write(RSP0 + 0x30, 8, ERR_B)   # +0xa8: second pointer
        m.regs = [regs[r] for r in range(16)]
        pc = self.entry
        limit = 20000
        while pc != SEND:
            limit -= 1
            if limit < 0:
                raise X.Halt("step limit")
            row = m.cache.get(pc)
            if row is None:
                row = X.decode(m.read_code, pc)
                m.cache[pc] = row
            m.seen.add(pc)
            pc = m.step(row)
            if not FUNC <= pc < 0x5A7B155:
                raise X.Halt("left the function at %#x" % pc)
        rsp = m.regs[X.RSP]
        if rsp != RSP0:
            raise X.Halt("stack moved")
        msg = mem.bytes_at(rsp + 0x80, 0x40)
        first = struct.unpack_from("<Q", msg)[0]
        out = {"case": self.name, "entry": "%#x" % self.entry, "kind": self.kind, "param": self.param,
               "pre_drop": self.pre, "frees": self.frees, "writer": self.writer,
               "lock_after": mem.read(LOCK + 0x10, 1), "arc_count": mem.read(ARC + 0x10, 8),
               "message_counter": mem.read(CHAN + 0x1C0, 8), "send_rsi_is_message": m.regs[X.RSI] == rsp + 0x80,
               "send_rdi_is_chan_0x80": m.regs[X.RDI] == CHAN + 0x80,
               "state_0x120": mem.read(STATE + 0x120, 2), "done_byte": mem.read(X.HEAP_BASE + 0x5000, 1)}
        if first >= NICHE:
            out["message"] = {"word0": "%#x" % first, "context": msg[8:0x30] == CONTEXT}
        else:
            out["message"] = {"cap": first, "ptr_is_items": struct.unpack_from("<Q", msg, 8)[0] == ITEMS,
                              "len": struct.unpack_from("<Q", msg, 16)[0], "context": msg[0x18:0x40] == CONTEXT}
        return out


def observations(image, patches=None):
    rows, seen = [], set()
    for case in CASES:
        run = Run(image, case, patches)
        try:
            row = run.run()
        except (X.Halt, X.EvidenceError) as exc:
            row = {"case": case[0], "halt": str(exc)}
        rows.append(row)
        seen |= run.m.seen
    return rows, seen


CONTROLS = [
    # The empty selection's tag.
    ("empty_tag_0x13", [(0x5A7A505, "41b612", "41b613")]),
    # The select-error tag.
    ("error_tag_0x13", [(0x5A7A5D5, "41b612", "41b613")]),
    # The record's Ok test: treat 0x2f as the success tag.
    ("record_ok_tag", [(0x5A7A699, "80bc2408020000" + "2e", "80bc2408020000" + "2f")]),
    # Take the first element's hash instead of the last (drop the length scaling).
    ("record_first_hash", [(0x5A7A6C6, "4869d2b0010000", "4869d200000000")]),
    # The message's error niche: r13+3 -> r13+4.
    ("message_niche", [(0x5A7A8BD, "498d4d03", "498d4d04")]),
]


def variant_names(image):
    """Tag -> literal for the Err serializer 0x5a72eb0 (jump table 0x939740) for the tags used here."""
    def rd(va, n):
        return bytes(image.blob[image.offset(va):image.offset(va) + n])
    start, end = image.exact_fde(SERIALIZE_ERR)
    names = {}
    for tag in (0x10, 0x11, 0x12, 0x13, 0x14, 0x20):
        target = JUMP_TABLE + struct.unpack("<i", rd(JUMP_TABLE + 4 * tag, 4))[0]
        if not start <= target < end:
            raise SystemExit("tag %#x jumps outside 0x5a72eb0" % tag)
        va, literal = target, None
        lea = None
        for _ in range(48):
            row = X.decode(rd, va)
            raw = rd(va, row.size)
            if raw[:3] == b"\x48\x8d\x35":
                lea = va + row.size + struct.unpack_from("<i", raw, 3)[0]
            if raw[:1] == b"\xba" and lea is not None:
                literal = rd(lea, struct.unpack_from("<I", raw, 1)[0]).decode()
                break
            va = row.next
        names["%#x" % tag] = {"target": "%#x" % target, "literal": literal}
    return names


def static_evidence(image):
    def rd(va, n):
        return bytes(image.blob[image.offset(va):image.offset(va) + n])
    out = {}
    if image.fde(SEND)[0] != FUNC:
        raise SystemExit("0x5a7a968 is not in 0x5a79730")
    def call_target(va):
        raw = rd(va, 5)
        if raw[0] != 0xE8:
            raise SystemExit("no direct call at %#x" % va)
        return va + 5 + struct.unpack_from("<i", raw, 1)[0]
    out["calls"] = {"%#x" % va: "%#x" % call_target(va) for va in (0x5A7A674, 0x5A7A772, SEND, 0x5A7A1B7)}
    if call_target(0x5A7A772) != WRITER or call_target(0x5A7A674) != PRE_DROP:
        raise SystemExit("writer edges moved")
    # The record label and its length.
    out["record_label"] = {"lea": "0x5a7a70d", "va": "0x93b6dd", "len_store": rd(0x5A7A71C, 12).hex(),
                           "text": rd(0x93B6DD, 0x16).decode()}
    # The peer list read: tag 0, label `rpc_client_get_peers` (20 bytes) at rsp+0x80, call 0x4f266f0.
    out["peer_read"] = {"label": rd(0x93B24D, 0x14).decode(), "len_store": rd(0x5A7A181, 12).hex(),
                        "tag_store": rd(0x5A7A18D, 12).hex(), "callee": "%#x" % call_target(0x5A7A1B7),
                        "callee_profile_byte_test": rd(0x4F26709, 4).hex()}
    if out["record_label"]["text"] != "Rpc requester response" or out["peer_read"]["label"] != "rpc_client_get_peers":
        raise SystemExit("labels moved")
    out["variants"] = variant_names(image)
    return out


def tsv_rows(rows):
    lines = ["case\tentry\tinput\tresult_tag\trecord_flag\trecord_word\trecord_last\tfrees\tmessage"]
    for r in rows:
        if "halt" in r:
            lines.append("%s\thalt\t\t\t\t\t\t\t" % r["case"])
            continue
        w = r["writer"]
        inp = {"empty": "no_peer", "ok": "response:%d", "err": "error:%#x"}[r["kind"]]
        inp = inp % r["param"] if "%" in inp else inp
        last = "-" if w["last_hash"] is None else ("item%d" % [item_hash(i).hex() for i in range(8)].index(w["last_hash"])
                                                    if w["last_hash"] in [item_hash(i).hex() for i in range(8)] else "?")
        msg = r["message"]
        m = msg["word0"] if "word0" in msg else "vec:%d" % msg["len"]
        lines.append("\t".join([r["case"], r["entry"], inp, "%#x" % w["result_tag"], str(w["flag"]),
                                str(w["word"]), last, ",".join(r["frees"]), m]))
    return "\n".join(lines) + "\n"


def main():
    image = X.load_image()
    rows, seen = observations(image)
    halted = [r for r in rows if "halt" in r]
    for r in halted:
        print("HALT", r["case"], r["halt"])
    if halted:
        raise SystemExit(1)
    static = static_evidence(image)
    print("static", json.dumps(static, sort_keys=True))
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
            mutated, _ = observations(image, patches)
            changed = [b["case"] for b, m in zip(rows, mutated) if b != m]
            controls.append({"name": name, "sites": [{"va": "%#x" % va, "old": o, "new": n} for va, o, n in sites],
                             "changed_cases": changed})
            print("control %-18s changed %d/%d cases: %s" % (name, len(changed), len(rows), ",".join(changed)))
            if not changed:
                raise SystemExit("control %s changed nothing" % name)
    tsv = tsv_rows(rows)
    doc = {
        "target": {"path": "artifacts/node/115/hl-node", "sha256": X.SHA256},
        "function": "%#x" % FUNC,
        "executed_instructions": len(seen),
        "static": static,
        "hashes": {"item%d" % i: item_hash(i).hex() for i in range(3)},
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
        if retained["cases"] != json.loads(json.dumps(rows)) or retained["static"] != json.loads(json.dumps(static)):
            raise SystemExit("records.json differs from the replay")
        if controls and retained["controls"] != controls:
            raise SystemExit("records.json controls differ")
    print(tsv, end="")
    print("cases=%d controls=%d executed=%d vectors_sha256=%s" % (len(rows), len(controls), len(seen),
                                                                  doc["vectors_sha256"]))


if __name__ == "__main__":
    main()

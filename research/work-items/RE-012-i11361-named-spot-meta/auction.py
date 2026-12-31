"""Named pt.gpa -> #115 priority read -> selector 51. All input states are synthetic."""
import hashlib
import json
from unittest.mock import patch

from interest import History
from verify import HERE, P, SHA, addresses, check_manifest, need, o

x = o.live.x
READ, QUOTE, BUILD = 0x2A57250, 0x3BE5790, 0x2F055B0
RELEASE = (0x2A57AB5, 0x2A57E45)
TAIL = (0x2A57616, 0x2A57886)
CASES = ("nil", "empty", "rows", "active", "swap", "future", "five", "timed",
         "before-half", "at-half", "later", "precision")


def tracker_shift(image):
    def site(va, count):
        start = image.offset(va)
        return bytes(image.blob[start:start + count])

    pt, = [r for r in o.live.named.v.RECORDS if r["scope"] == "exchange" and r["index"] == 53]
    need(pt["key"] == "pt", "priority tracker")
    for kind, base in (("compact", 0x3858), ("expanded", 0x43C8)):
        (source, _), = pt[kind]["source_args"]
        need(site(int(source, 16), 7) == b"\x49\x8d\x97" + base.to_bytes(4, "little"), kind)
        call = int(pt[kind]["value_call"][0], 16)
        edge = site(call, 5)
        need(edge[0] == 0xE8 and call + 5 + int.from_bytes(edge[1:], "little", signed=True) == 0x5676590,
             "priority writer")
    need(site(0x567664A, 7) == bytes.fromhex("4d8d8788000000"), "auction field +0x88")
    for pc in (0x2A57370, 0x2A57490):
        need(site(pc, 7) == bytes.fromhex("483b8250440000"), "auction vector +0x4450")
    shift = addresses(image)
    need(shift == (0x43C8 + 0x88) - (0x3858 + 0x88), "priority tracker shift")
    return shift


def checkpoint(case):
    raw = (P / "orders.rmp").read_bytes()
    need(hashlib.sha256(raw).hexdigest() ==
         "db10d82fe39d0f03866a2fa0e1ea9ed60cc51c90b5a7fad99e3656f3a08df63c", "orders")
    state = o.mp.load(raw)
    exchange = state["exchange"]
    tracker = exchange["pt"]
    rows = tracker["gpa"]
    need(len(rows) == 2, "seed slots")
    for i, row in enumerate(rows):
        auction = row["a"]
        auction.put("token", i)
        if case != "rows":
            guard = auction["bucket_guard"]
            guard.put("bucket_millis", 1000)
            guard.put("last_bucket", 1_704_164_645 + int(case == "future"))
            auction.put("start_gas_wei", 5_000_000_000 * (i + 1))
            auction.put("min_gas", 1_000_000)
        if case == "swap":
            cw, pw = row["cw"], row["pw"]
            row.put("pw", cw)
            row.put("cw", pw)
    if case == "precision":
        exchange["locus"]["scl"]["meta"]["token_infos"][1]["spec"].put("weiDecimals", 6)
    if case == "nil":
        tracker.put("gpa", None)
    if case == "empty":
        tracker.put("gpa", [])
    if case == "five":
        tracker.put("gpa", rows * 2 + rows[:1])
    clock = {"before-half": "678499999", "at-half": "678500", "later": "800"}
    if case in clock:
        exchange["locus"]["ctx"].put("time", "2024-01-02T03:04:05." + clock[case])
    return o.mp.dump(state)


def read(image, case, flip=False):
    timed = int(case == "timed")
    pc = TAIL[timed]
    off = image.offset(pc)
    need(bytes(image.blob[off:off + 4]) == b"\x48\x83\xc2\x45", "previous winner offset")
    raw = checkpoint(case)
    loaded = o.live.Loaded(image, raw)
    w = History(image, loaded, {pc + 3: 0x40} if flip else None)
    data = loaded.state
    shift = tracker_shift(image)
    expanded = data[:0x7C0] + bytes([0xA5]) * shift + data[0x7C0:]
    w.S = w.new(len(expanded), expanded)
    with patch.object(o.live, "WRITER", 0x5481900):
        need(w.file() == raw, "round trip " + case)
    server, ctx = w.zero(0xC00), w.zero(0x100)
    w.words(server + 0x120, 1, 0 if timed else 1_000_000_000)
    w.words(server + 0xB00, w.S)
    w.lock = server + 0x6A8
    w.unlock = RELEASE[timed]
    w.cache[w.unlock] = x.Insn(w.unlock, 5, "xadd")
    result, out = w.zero(0x180), w.zero(0x180)
    w.seen.clear()
    w.call(READ, (result + 8, server, ctx))
    need(w.unlock in w.seen and w.q(w.lock) == 0, "release")
    n = {"nil": 0, "empty": 0, "five": 5}.get(case, 2)
    need((w.q(result + 8) == 1 << 63) == (case == "nil"), "vector niche")
    if case != "nil":
        need(w.q(result + 24) == w.q(result + 48) == n, "parallel lengths")
    need(all((va in w.seen) == bool(n) for va in (pc, QUOTE, BUILD)), "read path")
    need((0x2A575A0 in w.seen) == (n == 5), "four-row path")
    w.words(result, 53)
    w.call(0x2F00C30, (out, result))
    need(0x2F003B0 in w.seen and w.memory.read(out + 0x88, 2) == 200, "status")
    body = w.b(w.q(out + 0x70), w.q(out + 0x78)).decode()
    print(case, "cw control" if flip else "pw", n, hashlib.sha256(raw).hexdigest(), body[:55])
    return body


def render(image):
    need(image.exact_fde(READ) == (READ, 0x2A58032), "reader")
    bodies = {name: read(image, name) for name in CASES}
    need(bodies["nil"] == "null" and bodies["empty"] == "[[],[]]", "absent or empty")
    need(bodies["timed"] == bodies["active"] != bodies["swap"], "timer and winner")
    for name in ("active", "timed"):
        need(read(image, name, True) == bodies["swap"], "winner control")
    slots, auctions = json.loads(bodies["active"])
    need(json.loads(bodies["five"]) == [v * 2 + v[:1] for v in (slots, auctions)], "batch order")
    need(bodies["before-half"] == bodies["active"] != bodies["at-half"], "rounding")
    return "".join(f"{case}\t{body}\n" for case, body in bodies.items()).encode()


if __name__ == "__main__":
    check_manifest()
    need((HERE / "auctions.tsv").read_bytes() == render(x.load_image(expected=SHA)), "auction replies")

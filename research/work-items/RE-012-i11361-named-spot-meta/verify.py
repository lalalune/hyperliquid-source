"""Node #115 spot metadata and market visibility. Interpret the ELF as data."""
from pathlib import Path
import hashlib
import json
import sys
import struct
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
P = HERE.parent / "RE-012-i11358-state-file-cancels"
sys.path.insert(0, str(P))
import orders115 as o  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def need(ok, why):
    if not ok:
        raise ValueError(why)


def scenario(case):
    raw = (P / "orders.rmp").read_bytes()
    need(hashlib.sha256(raw).hexdigest() ==
         "db10d82fe39d0f03866a2fa0e1ea9ed60cc51c90b5a7fad99e3656f3a08df63c", "orders fixture")
    t = o.mp.load(raw)
    e = t["exchange"]
    m = e["locus"]["scl"]["meta"]
    a, b = m["token_infos"]
    m.put("canonical_tokens2", [1])
    # Smaller ID on token 1. This also distinguishes tied market rows.
    m.put("token_id_to_token", [["0x000102030405060708090a0b0c0d0e0f", 1],
                                ["0x1112131415161718191a1b1c1d1e1f20", 0]])
    a["spec"].put("name", "USDZ")
    if case in ("two", "optional", "noncanonical"):
        e.put("spot_books", [])
        m.put("spot_infos", [])
        a.put("spots", [])
        b.put("spots", [])
    if case in ("optional", "noncanonical"):
        b.put("deployer", None)
        b.put("full_name", None)
        b.put("evm_contract", None)
        b.put("deployer_trading_fee_share", 0)
    if case == "noncanonical":
        m.put("canonical_tokens2", [])
        a.put("deployer_trading_fee_share", 12345)
        b["spec"].put("name", 'Test"Coin')
    if case in ("listed", "unlisted", "absent", "other", "tree"):
        a.put("spots", [])
    if case == "unlisted":
        b.put("spots", [])
    if case in ("duo", "quote"):
        pair = o.mp.Map(m["spot_infos"][0])
        pair.put("tokens", [0, 1])
        m["spot_infos"].append(pair)
        a.put("spots", [1])
        b.put("spots", [1, 0])
    if case in ("absent", "quote"):
        e["hyperliquidity"].put("spot_to_range", [])
    if case == "other":
        e["hyperliquidity"].put("spot_to_range", [[1, None]])
    if case == "tree":
        e["hyperliquidity"].put("spot_to_range", [[i, None] for i in range(65)])
    if case == "utd":
        m["outr"].put("utd", [1])
    if case in ("tto", "outcome", "second", "max"):
        m["outr"].put("tto", [[1, 2**64 - 1 if case == "max" else 1]])
    if case in ("outcome", "second", "max"):
        packet = P.parent / "RE-009-node115-abci-named-checkpoint"
        alternate = (packet / "alternate.rmp").read_bytes()
        need(hashlib.sha256(alternate).hexdigest() ==
             "bcd36f5396f3152371dd426483f4c7f8dea31b35340e91dc8b904d34e93df309", "side fixture")
        sides = o.mp.load(alternate)["exchange"]["locus"]["scl"]["meta"]["outr"]["ots"]
        sides[0][1]["s"][0 if case == "outcome" else 1].put("t", 1)
        if case == "max":
            sides[0][0] = 2**64 - 1
        m["outr"].put("ots", sides)
    return o.mp.dump(t)


def addresses(image):
    def read(at, size):
        off = image.offset(at)
        return bytes(image.blob[off:off + size])

    slots = [r for r in o.live.named.v.RECORDS if r["scope"] == "exchange" and r["index"] == 22]
    h, = slots
    need(h["key"] == "hyperliquidity", "field 22")
    writers = []
    for layout, ptr in (("compact", 0x3FC8), ("expanded", 0x4B38)):
        (pc, _), = h[layout]["source_args"]
        need(read(int(pc, 16), 7) == b"\x49\x8d\x97" + struct.pack("<I", ptr), "writer input")
        at = int(h[layout]["value_call"][0], 16)
        need(read(at, 1) == b"\xe8", "writer edge")
        writers.append(at + 5 + struct.unpack("<i", read(at + 1, 4))[0])
    need(writers[0] == writers[1] == 0x5677460, "shared field writer")
    need(read(0x2667271, 7) == bytes.fromhex("498d9f384b0000"), "expanded lookup")
    return 0x4B38 - 0x3FC8


CASES = ("two", "optional", "noncanonical", "listed", "unlisted", "absent", "other",
         "tree", "twice", "duo", "quote", "utd", "tto", "outcome", "second", "max")


def render(image):
    extra = addresses(image)
    lines = []
    for case in CASES:
        raw = scenario(case)
        loaded = o.live.Loaded(image, raw)
        data = loaded.state
        need(len(data) == 0x42C8, "compact state")
        for debug in (0, 1):
            w = o.live.Live(image, loaded)
            # Offset change in the named checkpoint writer, beginning at cls.
            live = data[:0x7C0] + bytes([0xA5]) * extra + data[0x7C0:]
            w.S = w.new(len(live), live)
            with patch.object(o.live, "WRITER", 0x5481900):
                need(w.file() == raw, "expanded state round trip")
            meta = w.zero(0x80)
            w.call(0x2667140, (meta, w.S, debug))
            if case in ("two", "optional", "noncanonical"):
                need(w.q(meta + 16) == 0 and w.q(meta + 40) == 2, "empty market lengths")
                need(0x2667AE8 not in w.seen and 0x2667AC0 not in w.seen, "unexpected market lookup")
            if case in ("listed", "absent", "other", "tree"):
                need(w.q(meta + 16) == int(case in ("listed", "tree")), "market visibility")
                need((0x2667AC0 if case == "tree" else 0x2667AE8) in w.seen, "range lookup")
            reply = w.zero(0x180)
            w.call(0x2EF5C90, (reply, meta))
            need(w.memory.read(reply + 0x88, 2) == 200, "HTTP status")
            body = w.b(w.q(reply + 0x70), w.q(reply + 0x78)).decode()
            tokens = json.loads(body)["tokens"]
            need(all(("debugDetails" in token) == bool(debug) for token in tokens), "debug toggle")
            lines.append(f"{case}\t{debug}\t{body}")
    return "\n".join(lines) + "\n"


def check_manifest():
    names = ("README.md", "auction.py", "auctions.tsv", "interest.py", "interest.tsv",
             "offline.log", "replies.tsv", "verify.py")
    files = [HERE / name for name in names]
    manifest = "".join(
        f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.relative_to(ROOT).as_posix()}\n"
        for f in files
    )
    need((HERE / "MANIFEST.sha256").read_bytes() == manifest.encode(), "evidence manifest")


if __name__ == "__main__":
    check_manifest()
    image = o.live.x.load_image(expected=SHA)
    data = render(image).encode()
    need((HERE / "replies.tsv").read_bytes() == data, "spotMeta replies")
    need(len(data.splitlines()) == 32, "reply count")
    print("32 exact HTTP 200 bodies across 16 named states with and without debug details")

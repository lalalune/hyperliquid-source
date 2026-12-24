"""Synthetic named state and independent raw subtree checks. Run from the repo root."""
import hashlib
import json
from pathlib import Path
import runpy
import struct
import sys

PACKET = Path(__file__).resolve().parent
BASE = Path("research/work-items")
REF = BASE / "RE-009-node115-hash-signature-tracker-root/reference.py"
NAMES = BASE / "RE-009-node115-checkpoint-to-root-slots/records.json"
assert hashlib.sha256(REF.read_bytes()).hexdigest() == "a506be29cff87c47c46eb315dcb0b14bd8610af6aa59872c15b089674e147be6"
assert hashlib.sha256(NAMES.read_bytes()).hexdigest() == "54a682f9cfa0bde0e12bc65bafa337142de5081017c6403630fc7405aaf7f4ca"
ref = runpy.run_path(str(REF))
assert ref["self_test"]() == 6
names = json.loads(NAMES.read_text())


def pack(v):
    if v is None:
        return b"\xc0"
    if type(v) is bool:
        return b"\xc3" if v else b"\xc2"
    if type(v) is int:
        return ref["_uint"](v)
    if type(v) is float:
        return b"\xcb" + struct.pack(">d", v)
    if type(v) is str:
        text = v.encode()
        return (bytes([160 + len(text)]) if len(text) < 32 else bytes([217, len(text)])) + text
    if type(v) is list:
        return ref["_array"](len(v)) + b"".join(map(pack, v))
    assert type(v) is dict
    header = bytes([128 + len(v)]) if len(v) < 16 else b"\xde" + struct.pack(">H", len(v))
    return header + b"".join(pack(k) + pack(val) for k, val in v.items())


def word(n):
    return bytearray(struct.pack("<d" if type(n) is float else "<Q", n))


def one(n):
    return bytearray([n])


def clock(seconds, nanos):
    return bytearray(struct.pack("<qI", seconds, nanos))


def qty(n):
    return [word(n), bytearray()]


def option(n):
    return [n, word(n is not None)]


def addresses(*values):
    return [bytearray.fromhex("".join(v[2:] for v in values)) if values else None, word(len(values))]


U = 2**64 - 1
A, B = "0x" + "01" * 20, "0x" + "ef" * 20
T, P, Z = "2000-02-29T12:34:56.000123456", "1969-12-31T23:59:59.999999999", "1970-01-01T00:00:00"
# Different order from the raw visitor, including both hardfork words.
ctx = dict(height=30, hardfork=dict(round=12, version=42), hardfork_height=17,
           tx_index=0, round=500, prev_time=P, time=T, next_oid=26, next_lid=256,
           next_twap_id=66052, mac=79, use_system_nonce=False, system_nonce=77)
locus = {0: ctx, 5: "Mainnet", 6: True, 9: [B], 13: "reduceOnly", 14: U, 16: []}
top = {7: [A, B], 11: dict(err_duration=3.5, first_err_time=None, last_err_time=Z),
       12: -0.0, 13: None, 15: P, 16: Z, 17: U, 23: False, 24: 128, 25: 0.25,
       26: 0, 27: dict(ptc=701, mptc=600), 28: None,
       37: -0.0, 38: True, 42: dict(daily_px_range=5, total_oi_cap2=1,
           oi_sz_cap_per_perp=2, max_transfer_ntl2=3,
           max_under_initial_margin_transfer_ntl2=4, max_n_users_with_positions=U),
       44: [], 45: T, 46: True, 47: U, 50: False,
       51: dict(m="x", half_life=None, max_slippage=-0.0, max_n_depositors=45),
       54: "0x" + "00" * 20, 55: 65536}
for i in (4, 5, 14, 20, 33, 43):
    top[i] = dict(bucket_millis=1000 + i, last_bucket=i)
for i, end in ((29, None), (30, 0)):
    top[i] = dict(bucket_guard=top[4], start_gas_wei=10, end_gas_wei=end, token=13,
                  initial_gas_to_last_auction_gas_ratio=14, min_gas=15)


def fields(scope, table):
    return {r["key"]: table.get(r["index"]) for r in names if r["scope"] == scope}


exchange = {"locus": fields("locus", locus), **fields("exchange", top)}
assert len(exchange) == 59 and len(exchange["locus"]) == 17
fixture = pack({"exchange": exchange})
# Expected trees are independent of both the Rust decoder and the compact reader.
previous, epoch, now = clock(-1, 999999999), clock(0, 0), clock(951827696, 123456)
children = {0: [word(17), [word(42), word(12)], word(30), option(word(0)),
                word(500), now, previous, word(26), word(256), word(66052), word(77),
                one(0), word(79)], 5: one(3), 6: one(1), 9: addresses(B),
            13: [word(1)], 14: word(U)}
roots = {7: addresses(A, B), 11: [word(3.5), option(None), option(epoch)],
         12: word(-0.0), 13: option(None), 15: previous, 16: epoch, 17: word(U),
         23: one(0), 24: word(128), 25: word(0.25), 26: option(qty(0)),
         27: [qty(600), qty(701)], 28: option(None),
         37: option(word(-0.0)), 38: one(1), 42: list(map(word, [1, 2, 3, 4, 5, U])),
         44: addresses(), 45: now, 46: one(1), 47: qty(U), 50: one(0),
         51: [[word(1)], option(None), word(-0.0), word(45)],
         54: option(bytearray(20)), 55: word(65536)}
for i in (4, 5, 14, 20, 33, 43):
    roots[i] = [word(i), word(i + 1000)]
for i, end in ((29, None), (30, qty(0))):
    roots[i] = option([roots[4], qty(10), option(end), word(13), word(14), qty(15)])
out = []
for name, rows in (("exchange", roots), ("locus", children)):
    for index, tree in sorted(rows.items()):
        preimage = ref["encode"](ref["reduce"](tree))
        out.append(f"{name}\t{index}\t{preimage.hex()}\n")
for name, data in [("named.rmp", fixture), ("oracle.tsv", "".join(out).encode())]:
    if sys.argv[1:] == ["--write"]:
        (PACKET / name).write_bytes(data)
    assert (PACKET / name).read_bytes() == data
    print(name, len(data), hashlib.sha256(data).hexdigest())
print("Synthetic oracle verified", len(roots), "Exchange slots", len(children), "Locus children")

#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-012 #11361: how eth_call of node #115 turns a request into a transaction, and what it refuses.

A request goes through #115's own reader (RE-012-i11361-evm-simulation-params). Then these functions of
the target are interpreted in the order in which the adapter 0x2a098b0 and the executor 0x2962aa0 call
them: 0x2a04660 (transaction environment), 0x2a2fd10 (gas that the sender can pay for), 0x2b92c10
(checks of the transaction), 0x2973440 (the sender's balance), 0x2b93430 (executor error to RPC error)
and 0x5bdbf30 (RPC error to code and text). The block environment comes from 0x433dc40.
Writes vectors.json with --write; otherwise compares with it. Prints observations.txt.
"""
import importlib.util
import json
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent


def load(name, packet, file="verify.py"):
    spec = importlib.util.spec_from_file_location(name, HERE.parent / packet / file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


P = load("params", "RE-012-i11361-evm-simulation-params")
C = load("context", "RE-012-i11361-simulation-context")
E = load("errors", "RE-012-i11361-simulation-errors")
X, Without, H, require = P.X, P.V.S.Without, P.V.S.H, P.require
sys.path.insert(0, str(HERE.parent / "RE-011-i3918-transaction-execution"))
import node as BLOCKS  # noqa: E402

TX_ENV, ALLOWANCE, CHECKS, PAYMENT, TO_RPC, BASIC = 0x2A04660, 0x2A2FD10, 0x2B92C10, 0x2973440, 0x2B93430, 0x294E890
ENV, TX, REQ, CTX, OUT, DB, MONEY = (H + 0xF00000 + 0x1000 * n for n in range(7))
CHAIN, CAP, BLOCK_GAS, BASE_FEE = 996, 30_000_000, 0x90, 0x98
A, B = "a1" * 20, "b2" * 20
# GAS, GASPRICE and CALLDATASIZE as three words.
PROBE = "5a5f523a60205236604052" + "60605ff3"


def environment(image):
    """The block environment of 0x433dc40 with the changes of the eth_call adapter."""
    built = BLOCKS.Node(image, {}, {}, chain=CHAIN, big=True)
    real = built.mem.bytes_at(built.ctx, 0x210)
    machine = C.machine

    def with_real(img, patches=None):
        m = machine(img, patches)
        slot = m.slot
        m.slot = lambda va, hook: slot(va, (lambda m: m.memory.put_bytes(m.regs[X.RDI], real)) if va == 0x64E6E10 else hook)
        return m
    C.machine = with_real
    try:
        env = C.adapter(image, 0x2A098B0)["env"]
    finally:
        C.machine = machine
    return real, bytearray(env)


class Simulation:
    def __init__(self, image, env, patches=None):
        self.image, self.env, self.patches = image, env, patches
        self.node = P.Node(image, patches)
        self.m = self.node.m
        self.m.calls[BASIC] = self.m.slots[BASIC] = self.basic

    def basic(self, m):
        m.memory.put_bytes(m.regs[X.RDI], struct.pack("<Q", 1) + self.balance.to_bytes(32, "little") + bytes(0x40))

    def call(self, entry, **regs):
        self.m.memory.put_bytes(OUT, bytes(0x200))
        self.m.run(entry, {getattr(X, name): value for name, value in regs.items()})
        return self.m.memory.bytes_at(OUT, 0x200)

    def refused(self, record):
        # The record points into the memory of this machine, so the converter runs here.
        self.m.memory.put_bytes(CTX, record[:0x60])
        out = self.call(E.CONVERT, RDI=OUT, RSI=CTX)
        word = lambda at: struct.unpack_from("<Q", out, at)[0]  # noqa: E731
        require(word(0) == 2, "an error without data")
        code, = struct.unpack_from("<i", out, 0x34)
        return {"code": code, "message": self.m.memory.bytes_at(word(0x20), word(0x28)).decode()}

    def executor(self, record):
        self.m.memory.put_bytes(CTX, record[:0x40])
        return self.refused(self.call(TO_RPC, RDI=OUT, RSI=CTX))

    def ask(self, params):
        given = json.loads(params)
        request, _, state, block = (given + [None] * 3)[:4]
        self.balance = int(((state or {}).get("0x" + A) or {}).get("balance", "0"), 0)
        read = self.node.ask(P.CALL, params)
        require('"error"' not in read, "a request that #115 reads: " + read)
        self.m.real = Without(self.m.real, BASIC)
        mem, env = self.m.memory, bytearray(self.env)
        if block:
            env[BASE_FEE:BASE_FEE + 8] = int(block["baseFee"], 0).to_bytes(8, "little")
        tx = bytearray(self.node.found[:0x1E0])
        asked = struct.unpack_from("<2Q", tx, 0x80)
        struct.pack_into("<2Q", tx, 0x80, 1, min(asked[1], CAP) if asked[0] else CAP)     # 0x2a09b53
        struct.pack_into("<Q", tx, 0x90, 0)                                               # the nonce is dropped
        mem.put_bytes(ENV, bytes(env))
        mem.put_bytes(REQ, bytes(tx))
        mem.put_bytes(DB, bytes(0x200))
        out = bytearray(self.call(TX_ENV, RDI=OUT, RSI=ENV, RDX=REQ, RCX=DB))
        if out[0] == 2:
            return self.refused(out[0x10:])
        price = int.from_bytes(out[0x50:0x60], "little")
        if price and not asked[0]:
            mem.put_bytes(TX, bytes(out))
            limit = self.call(ALLOWANCE, RDI=OUT, RSI=DB, RDX=TX)
            if limit[0]:
                # The adapter wraps the cost and the balance in kind 5 of the transaction errors.
                return self.refused(b"\x0f" + bytes(15) + struct.pack("<Q", 5) + limit[8:0x48] + bytes(8))
            struct.pack_into("<Q", out, 0xD8, min(CAP, *struct.unpack_from("<Q", limit, 8)))
        # The context of the executor: block, transaction, configuration.
        mem.put_bytes(TX, bytes(env[:0xE0] + out[:0x120] + env[0xE0:0x150]))
        checked = self.call(CHECKS, RDI=OUT, RSI=TX)
        if checked[0] != 0x25:
            return self.executor(checked)
        mem.put_bytes(MONEY, self.balance.to_bytes(32, "little"))
        paid = self.call(PAYMENT, RDI=OUT, RSI=MONEY, RDX=TX + 0xE0, RCX=TX)
        if paid[0] != 0x21:
            return self.executor(paid)
        word = lambda at, size=8: int.from_bytes(out[at:at + size], "little")  # noqa: E731
        return {"type": out[0x111], "gasLimit": word(0xD8), "gasPrice": str(price), "chainId": word(0x28), "data": word(0x40),
                "left": str(int.from_bytes(paid[8:40], "little"))}


def row(request, balance=None, base=None, gas=100_000):
    if gas is not None:
        request = {"gas": hex(gas), **request}
    request = {"from": "0x" + A, "to": "0x" + B, **request}
    state = {"0x" + B: {"code": "0x" + PROBE}}
    if balance is not None:
        state["0x" + A] = {"balance": hex(balance)}
    return json.dumps([request, None, state] + ([{"baseFee": hex(base)}] if base is not None else []), separators=(",", ":"), sort_keys=True)


HASH1, HASH2 = "0x01" + "22" * 31, "0x02" + "22" * 31
SIGNED = {"chainId": "0x1", "address": "0x" + B, "nonce": "0x0", "yParity": "0x0", "r": "0x1", "s": "0x1"}
RICH = 1 << 200


def requests():
    fees = [None, 0, 1, 99_999_999, 100_000_000, 100_000_001, 250_000_000, (1 << 128) - 1]
    named = lambda **fee: {name: hex(value) for name, value in fee.items() if value is not None}  # noqa: E731
    for cap in fees:
        for tip in fees:
            yield row(named(maxFeePerGas=cap, maxPriorityFeePerGas=tip), RICH)
    for price in fees[1:]:
        yield row(named(gasPrice=price), RICH)
        yield row(named(gasPrice=price, maxFeePerGas=price), RICH)
        yield row(named(gasPrice=price, maxPriorityFeePerGas=0), RICH)
    for base in (0, 7, (1 << 64) - 1):
        for cap, tip in ((None, 3), (6, None), (7, None), (6, 6), (20, 3), (0, 0), (0, 1), ((1 << 64) + 5, 9)):
            yield row(named(maxFeePerGas=cap, maxPriorityFeePerGas=tip), RICH, base)
    # Gas from the balance: the effective price counts and not the cap.
    fee = 100_000_000
    for balance in (0, 1, 99_999 * fee, 100_000 * fee, 200_000 * fee, 40_000_000 * fee):
        for gas in (None, 100_000):
            for request in ({}, named(gasPrice=fee), named(maxFeePerGas=5 * fee), named(maxFeePerGas=2 * fee, maxPriorityFeePerGas=1),
                            named(gasPrice=0), named(gasPrice=fee, value=1), named(value=1)):
                yield row(request, balance, gas=gas)
    yield row(named(gasPrice=1, value=(1 << 256) - 1), (1 << 256) - 1)
    yield row({"maxFeePerGas": hex(5 * fee), "maxPriorityFeePerGas": hex(5 * fee)}, 300_000 * fee)
    # The chain and the type.
    for chain in (995, 996, 997, 0, (1 << 64) - 1):
        yield row({"chainId": hex(chain)}, RICH)
    for kind in ("0x0", "0x1", "0x2", "0x3", "0x4", "0xff"):
        yield row({"type": kind}, RICH)
    for request in (
            {"accessList": []}, {"accessList": [], "maxFeePerGas": "0x0"}, {"authorizationList": []}, {"authorizationList": [SIGNED]},
            {"authorizationList": [SIGNED], "chainId": "0x1"}, {"authorizationList": [SIGNED], "gasPrice": "0x1"},
            {"authorizationList": [SIGNED], "gasPrice": "0x1", "maxFeePerGas": "0x1"},
            {"blobVersionedHashes": []}, {"blobVersionedHashes": [], "gasPrice": "0x1", "maxFeePerGas": "0x1"},
            {"blobVersionedHashes": [HASH1]}, {"blobVersionedHashes": [HASH2]}, {"blobVersionedHashes": [HASH1, HASH2]}, {"blobVersionedHashes": [HASH2], "chainId": "0x1"},
            {"blobVersionedHashes": [HASH1], "maxFeePerBlobGas": "0x0"}, {"blobVersionedHashes": [HASH1], "maxFeePerBlobGas": "0x0", "gasPrice": "0x1"},
            {"maxFeePerBlobGas": "0x1"}, {"maxFeePerBlobGas": "0x1", "gasPrice": "0x1"}, {"maxFeePerBlobGas": "0x1", "maxFeePerGas": "0x1"},
            {"maxFeePerBlobGas": "0x1", "blobVersionedHashes": []}, {"blobVersionedHashes": [HASH2], "authorizationList": []}):
        yield row(request, RICH)
    # The two names of the data.
    for request in ({"input": "0x1122"}, {"data": "0x1122"}, {"input": "0x1122", "data": "0x1122"}, {"input": "0x1122", "data": "0x"},
                    {"input": "0x", "data": "0x1122"}, {"input": "0x1122", "data": None}, {"input": "0x1", "data": "0x1", "x": 1},
                    {"input": "0x1122", "data": "0x1133", "gasPrice": "0x1", "maxFeePerGas": "0x1"},
                    {"input": "0x1122", "data": "0x1133", "maxFeePerGas": "0x1"}, {"input": "0x1122", "data": "0x1133", "chainId": "0x1"}):
        if "x" not in request:
            yield row(request, RICH)
    yield row({"nonce": "0x4d"}, RICH)
    # Creation with a long init code.
    for size in (0xC000, 0xC001):
        yield row({"to": None, "data": "0x" + "00" * size, "gas": hex(2_000_000)}, RICH)
    yield row({"to": None, "data": "0x" + "00" * 0xC001, "gas": hex(2_000_000), "chainId": "0x1"}, RICH)


# One changed byte each, and the request that is answered otherwise.
CONTROLS = [
    ("no chain ID check (0x2b92c78)", {0x2B92C7F: 0xEB}, row({"chainId": hex(995)}, RICH)),
    ("a set-code transaction from fork 11 (0x2b92d65)", {0x2B92D67: 0x0A}, row({"authorizationList": [SIGNED]}, RICH)),
    ("the version of a blob hash is 2 (0x2b92ff2)", {0x2B92FF6: 2}, row({"blobVersionedHashes": [HASH2]}, RICH)),
]


def main():
    image = X.load_image()
    real, env = environment(image)
    print("block environment for chain %d: number %d, gas limit %d, base fee %d, blob fee %d, fork %d" % (
        struct.unpack_from("<Q", env, 0x138)[0], struct.unpack_from("<Q", env, 0x30)[0], struct.unpack_from("<Q", env, BLOCK_GAS)[0],
        struct.unpack_from("<Q", env, BASE_FEE)[0], int.from_bytes(env[0x10:0x20], "little"), env[0x148]))
    print("changed by the eth_call adapter: " + ", ".join("+%#x %d -> %d" % (at, a, b) for at, (a, b) in enumerate(zip(real, env)) if a != b))
    simulation = Simulation(image, env)
    rows = [[params, simulation.ask(params)] for params in dict.fromkeys(requests())]
    text = "[\n" + ",\n".join(json.dumps(row, sort_keys=True) for row in rows) + "\n]\n"
    if "--write" in sys.argv:
        (HERE / "vectors.json").write_text(text)
    require((HERE / "vectors.json").read_text() == text, "vectors.json")
    texts = {}
    for _, found in rows:
        key = "%d %s" % (found["code"], found["message"]) if "code" in found else "transaction of type %d" % found["type"]
        if "insufficient funds" in key:
            key = key.split(": have")[0]
        texts[key] = texts.get(key, 0) + 1
    print("requests:", len(rows))
    for key, count in sorted(texts.items()):
        print("  %4d %s" % (count, key))
    print("changes to the target:")
    for name, patches, params in CONTROLS:
        expected, found = next(row[1] for row in rows if row[0] == params), Simulation(image, env, patches).ask(params)
        require(found != expected, "not noticed: " + name)
        print("  %s\n    before: %s\n    after:  %s" % (name, json.dumps(expected, sort_keys=True), json.dumps(found, sort_keys=True)))


if __name__ == "__main__":
    main()

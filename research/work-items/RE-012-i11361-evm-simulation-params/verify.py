#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-012 #11361: parameters of the simulations, eth_feeHistory, eth_getLogs and eth_sendRawTransaction in node #115.

As in RE-012-i11361-evm-read-params: the request text goes through the POST /evm handler 0x2e3cb60 into
the closure of the method. A refusal is the whole reply. When the parameters are accepted, the poll of
the method is entered with them in its state, and this script reads them there.
Writes vectors.json with --write; otherwise compares with it. Prints observations.txt.
"""
import importlib.util
import json
import pathlib
import re
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("read", HERE.parent / "RE-012-i11361-evm-read-params/verify.py")
R = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R)
V, X, require = R.V, R.X, R.require

CALL, ESTIMATE, FEES, LOGS, SEND = "eth_call", "eth_estimateGas", "eth_feeHistory", "eth_getLogs", "eth_sendRawTransaction"
METHODS = {CALL: (0x2D03200, 0x2A2A0E0), ESTIMATE: (0x2D03BA0, 0x2A225C0), FEES: (0x2D032B0, 0x2A1FD20),
           LOGS: (0x2D03A40, 0x2A2CB70), SEND: (0x16B3D20, 0x17480E0)}
R.METHODS.clear()
R.METHODS.update({method: (*row, ()) for method, row in METHODS.items()})
V.METHODS.update({method: row[0] for method, row in METHODS.items()})
X.STACK_SIZE = 0x200000                  # a blob sidecar is built on the stack
TLS = (1 << 64) - 0x1000                 # the thread block is at address 0
RANDOM_STATE = 0x1000 - 0x440           # its flag: the thread has the keys of its hash maps
SEEDS, SEEDS_END = 0x64FFE00, 0x6500000  # .bss with the hash seeds, zero until the first use
NONE = 1 << 63

base_decode = X.decode


def decode(read, va):
    """Also an fs: prefix, and `psubq` with the operands of `paddb`."""
    code = read(va, 4)
    if code[:3] == b"\x66\x0f\xfb":
        row = base_decode(lambda a, n: (b"\x66\x0f\xfc" + read(va + 3, 16))[:n] if a == va else read(a, n), va)
        row.op, row.target = "psubq", 0xFB
        return row
    if code[0] != 0x64:
        return base_decode(read, va)
    row = base_decode(read, va + 1)
    row.va, row.size = va, row.size + 1
    return row


X.decode = decode


class Node(R.Node):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        mem, step = self.m.memory, self.m.step

        def psubq(row):
            if row.op != "psubq":
                return step(row)
            a, b, low = self.m.xmm[row.a[1]], self.m.vector(row.b), (1 << 64) - 1
            self.m.xmm[row.a[1]] = (a - b & low) | ((a >> 64) - (b >> 64) & low) << 64
            return row.next
        self.m.step = psubq
        locate, self.tls, self.seeds = mem.locate, bytearray(0x1000), bytearray(SEEDS_END - SEEDS)

        def wider(address, count):
            if address >= TLS or address < 8:
                return self.tls, address - TLS if address >= TLS else 0
            if SEEDS <= address and address + count <= SEEDS_END:
                return self.seeds, address - SEEDS
            return locate(address, count)
        mem.locate = wider

    def fresh(self):
        super().fresh()
        self.tls[:], self.seeds[:] = bytes(len(self.tls)), bytes(len(self.seeds))
        self.tls[RANDOM_STATE] = 1

    def accepted(self, m):
        self.found = m.memory.bytes_at(m.regs[X.RSI], 0x900)
        raise R.Accepted

    def word(self, at, size=8):
        return int.from_bytes(self.found[at:at + size], "little")

    def text(self, at, count):
        return "0x" + (self.m.memory.bytes_at(at, count).hex() if count else "")

    def rows(self, at, size):
        """The items of an Option<Vec<T>> in the state; None is a capacity of 2^63."""
        capacity, pointer, count = struct.unpack_from("<3Q", self.found, at)
        return None if capacity == NONE else [self.m.memory.bytes_at(pointer + size * n, size) for n in range(count)]

    def table(self, at, size, key):
        """The keys of a hashbrown table at `at` in the state, in order."""
        control, mask, _, items = struct.unpack_from("<4Q", self.found, at)
        rows = [self.m.memory.bytes_at(control - size * (n + 1), key) for n in range(mask + 1)
                if self.m.memory.read(control + n, 1) < 0x80] if items else []
        require(len(rows) == items, "items of a table")
        return sorted("0x" + row.hex() for row in rows)

    def request(self):
        out, word = {}, self.word
        for at, name in ((0, "gasPrice"), (0x20, "maxFeePerGas"), (0x40, "maxPriorityFeePerGas"), (0x60, "maxFeePerBlobGas")):
            if word(at):
                out[name] = hex(word(at + 0x10, 16))
        for at, name in ((0x80, "gas"), (0x90, "nonce"), (0xA0, "chainId")):
            if word(at):
                out[name] = hex(word(at + 8))
        if word(0x140):
            out["value"] = hex(word(0x148, 32))
        for at, name in ((0x100, "input"), (0x120, "data")):
            if word(at):
                out[name] = self.text(word(at + 8), word(at + 16))
        if word(0x1B0, 1):
            out["type"] = hex(word(0x1B1, 1))
        if word(0x1B2, 1):
            out["from"] = "0x" + self.found[0x1B3:0x1C7].hex()
        if word(0x1C7, 1) < 2:
            out["to"] = "0x" + self.found[0x1C8:0x1DC].hex() if word(0x1C7, 1) else None
        rows = self.rows(0x168, 0x30)
        if rows is not None:
            out["accessList"] = [["0x" + row[0x18:0x2C].hex()] + [
                self.text(struct.unpack_from("<Q", row, 8)[0] + 32 * n, 32) for n in range(struct.unpack_from("<Q", row, 16)[0])]
                for row in rows]
        rows = self.rows(0x180, 0x20)
        if rows is not None:
            out["blobVersionedHashes"] = ["0x" + row.hex() for row in rows]
        rows = self.rows(0x198, 0x90)
        if rows is not None:
            number = lambda row, at, size: hex(int.from_bytes(row[at:at + size], "little"))
            out["authorizationList"] = [
                {"chainId": number(row, 0, 32), "nonce": number(row, 0x20, 8), "address": "0x" + row[0x28:0x3C].hex(),
                 "r": number(row, 0x40, 32), "s": number(row, 0x60, 32), "yParity": number(row, 0x80, 1)} for row in rows]
        return out

    def received(self):
        if self.method == FEES:
            rows = self.rows(0x10, 8)
            return {"count": self.word(0x38), "newest": self.words(0),
                    "percentiles": rows and [struct.unpack("<d", row)[0] for row in rows]}
        if self.method == LOGS:
            out = {"blockHash": "0x" + self.found[1:33].hex()} if self.found[0] else {}
            if not self.found[0]:
                out = {name: self.words(at) for name, at in (("from", 8), ("to", 0x18)) if self.word(at) != 6}
            return out | {"address": self.table(0x28, 20, 20),
                          "topics": [self.table(at, 32, 32) for at in (0x70, 0xB8, 0x100, 0x148)]}
        if self.method == SEND:
            return {"bytes": self.text(self.word(0x28), self.word(0x30))}
        block = self.found[0x840]
        out = {"request": self.request(), "block": None}
        if block != 2:
            out["block"] = self.words(0x848) if block else "hash 0x" + self.found[0x842:0x862].hex()
        return out

    def ask(self, method, params):
        try:
            return V.Node.ask(self, V.State(), method, params)
        except R.Accepted:
            return json.dumps(self.received())


H, A = '"0x%s"' % R.H, '"0x%s"' % ("a1" * 20)
B = '"0x%s"' % ("b2" * 20)
BYTES20 = str([1] * 20)
QUANTITIES = ['"0x77"', "119", '"119"', '"0x"', '""', '"0"', "0", '"0b101"', '"0o17"', '"0X7"', '"0x_7"', '"1_0"', '"zz"',
              '"0xg"', '"+1"', '"-1"', '" 1"', "-1", "-0", "1.0", "1e0", "null", "true", "[1]", "{}", '"\\u0031"', '"a\\"b"',
              '"0xff"', '"0x100"', '"0xffffffffffffffff"', '"0x10000000000000000"', "18446744073709551615",
              "18446744073709551616", '"0x%s"' % ("f" * 32), '"0x1%s"' % ("0" * 32), '"0x%s"' % ("f" * 64),
              '"0x1%s"' % ("0" * 64), '"0x%s"' % ("0" * 70), "1" * 64]
ADDRESSES = [A, A.replace("0x", ""), A.upper(), A[:-2] + '"', A[:-3] + 'g1"', A[:-1] + '00"', '""', '"0x"', '"latest"', "1",
             "null", "true", "{}", "[]", BYTES20, str([1] * 19), str([1] * 21), str([1] * 19 + [256]), "1.5"]
DATA = ['"0x1122"', '"1122"', '"0x"', '""', '"0X11"', '"0x1"', '"0x1g"', '"zz"', '"0xABcd"', "1", "null", "true", "{}", "[]",
        "[1,2]", "[256]", '["1"]', "[1.0]", '"a\\"b"', '"0x\\u0031\\u0031"']
FIELDS = {**dict.fromkeys(("gasPrice", "maxFeePerGas", "maxPriorityFeePerGas", "maxFeePerBlobGas", "gas", "nonce", "chainId",
                           "value", "type"), QUANTITIES), **dict.fromkeys(("from", "to"), ADDRESSES),
          **dict.fromkeys(("input", "data"), DATA)}


def access(address=A, keys="[%s]" % H):
    return '[{"address":%s,"storageKeys":%s}]' % (address, keys)


def signed(**change):
    row = {"chainId": '"0x1"', "address": A, "nonce": '"0x2"', "yParity": '"0x1"', "r": '"0x3"', "s": '"0x4"'} | change
    return "[{%s}]" % ",".join('"%s":%s' % pair for pair in row.items() if pair[1])


HASH_LISTS = ["[%s]" % H, "[%s,%s]" % (H, H), "[]", "null", H, "1", "{}", "[null]", "[1]", '["0x1"]', '["%s"]' % ("zz" * 32),
              "[%s]" % str([7] * 32), "[%s]" % str([7] * 31)]
OTHERS = {
    "accessList": [access(), access(keys="[]"), access(keys="null"), access(keys="1"), access(keys='["0x1"]'),
                   access(keys="[%s,%s]" % (H, str([7] * 32))), access(address="null"), access(address='"0x1"'), access(address="1"),
                   "[]", "null", "1", '"a"', "{}", "[1]", "[null]", "[{}]", '[{"address":%s}]' % A, '[{"storageKeys":[]}]',
                   '[{"address":%s,"storageKeys":[],"x":1}]' % A, '[{"address":%s,"address":%s}]' % (A, A), "[[%s,[%s]]]" % (A, H),
                   "[[%s]]" % A, "[[%s,[],1]]" % A, '[{"address":%s,"storage_keys":[]}]' % A,
                   '[{"address":%s,"storageKeys":[],"storageKeys":[]}]' % A, "[[]]"],
    "blobVersionedHashes": HASH_LISTS,
    "authorizationList": [
        signed(), signed(yParity=None, v='"0x1b"'), signed(v='"0x0"'), signed(v='"0x1"'), signed(yParity=None), signed(yParity="null"),
        signed(yParity="1"), signed(yParity='"0x100"'), signed(chainId=None), signed(chainId="1"), signed(chainId='"zz"'),
        signed(chainId='"0x%s"' % ("f" * 64)), signed(address=None), signed(address='"0x1"'), signed(address="null"),
        signed(nonce=None), signed(nonce='"0x10000000000000000"'), signed(nonce="2"), signed(r=None), signed(r='"zz"'), signed(r="3"),
        signed(s=None), signed(s="null"), signed(x="1"), signed(chain_id="1"), signed()[:-2] + ',"r":"0x3"}]', signed()[:-2] + ',"nonce":"0x3"}]',
        "[]", "null", "1", "{}", "[1]", "[null]", "[{}]", '["0x1"]', "[[]]"],
}
SIDECAR = ['"blobs":[],"commitments":[],"proofs":[]', '"blobs":1', '"blobs":[],"commitments":[],"cellProofs":[]', '"proofs":"zz"',
           '"blobs":["0x1"],"commitments":[],"proofs":[]']
WHOLE = ["{}", "null", "1", "-1", "1.5", "true", '"a"', "[]", "[1]", '{"foo":1}', '{"foo":{"a":[1,"b"]},"to":%s}' % A, '{"To":%s}' % A,
         '{"gas_price":1}', '{"tx_type":1}', '{"input":"0x11","data":"0x22"}', '{"input":"0x11","data":"0x11"}',
         '{"input":"0x1","data":"0x1"}', '{"data":"0x1","input":"0x1"}', '{"input":"0x1","gas":"zz"}', '{"gas":"zz","input":"0x1"}',
         '{"gasPrice":"0x1","maxFeePerGas":"0x2"}', '{"maxFeePerGas":"0x1","maxPriorityFeePerGas":"0x2"}',
         '{"to":%s,"value":"0x1","gas":"0x5208","from":%s,"nonce":"0x3","type":"0x2","input":"0x01"}' % (A, B),
         '{"input":"0x11","blobs":1,"foo":2}', '{ "gas" : 1 , "foo" : "\\u0061" }', '{"gas":1,"gas":null}', '{"foo":1,"foo":2}',
         *('{"%s":%s,"%s":%s}' % (name, value, name, value) for name, value in (
             ("from", A), ("to", A), ("gas", 1), ("input", '"0x11"'), ("data", '"0x11"'), ("accessList", "[]"), ("type", 1),
             ("blobVersionedHashes", "[]"), ("authorizationList", "[]"), ("value", 1)))]
BLOCK_FIELDS = {"number": "q", "blockNumber": "q", "difficulty": "q", "time": "q", "timestamp": "q", "gasLimit": "q", "baseFee": "q",
                "baseFeePerGas": "q", "blobBaseFee": "q", "coinbase": "a", "feeRecipient": "a", "random": "h", "prevRandao": "h",
                "beaconRoot": "h", "parentBeaconBlockRoot": "h"}
SHORT = {"q": ['"0x5"', "5", "null", '"zz"', '"0x10000000000000000"', "-1", "true", "[]", "1.5", '"0x1%s"' % ("0" * 64)],
         "a": [A, "null", "1", '"0x1"', '"0x"', str([1] * 19), str([1] * 21)],
         "h": [H, "null", "1", '"0x1"', '"zz"', str([7] * 31), "{}"]}
BLOCK_OVERRIDES = ["{}", "null", "1", '"a"', "true", "[]", "[1]", "[1,2,3,4,%s,%s,7,8,%s,{}]" % (A, H, H), "[1,2,3,4,5]",
                   "[1,2,3,4,%s,%s,7,8,%s,{},1]" % (A, H, H), '{"foo":1}', '{"number":1,"blockNumber":1}', '{"time":1,"time":1}',
                   '{"random":null,"prevRandao":null}', '{"gas_limit":1}',
                   *('{"blockHash":%s}' % value for value in ("null", "1", "[]", "{}", '{"5":%s}' % H, '{"0x5":%s}' % H, '{"5":"0x1"}',
                                                              '{"5":null}', '{"a":1}', '{"-1":%s}' % H, '{"":%s}' % H, '{" 5":%s}' % H,
                                                              '{"18446744073709551616":%s}' % H, '{"5":%s,"5":%s}' % (H, H), '{"05":%s}' % H,
                                                              '{"+5":%s}' % H, '{"5.0":%s}' % H, '{"1e1":%s}' % H, '{"5 ":%s}' % H, '{"-0":%s}' % H)),
                   *('{"%s":%s}' % (name, value) for name, kind in BLOCK_FIELDS.items() for value in SHORT[kind])]
STATE_FIELDS = {"balance": SHORT["q"], "nonce": SHORT["q"], "code": DATA, "movePrecompileToAddress": SHORT["a"],
                "MovePrecompileToAddress": SHORT["a"][:2], "state": ["{}", "null", "1", "[]", "{%s:%s}" % (H, H), '{"0x1":%s}' % H, '{%s:"0x1"}' % H, "{%s:1}" % H,
                "{%s:null}" % H, '{"5":%s}' % H, '{"zz":1}', '{"%s":%s}' % ("g" * 64, H)]}
STATE_FIELDS["stateDiff"] = STATE_FIELDS["state"]
STATE_OVERRIDES = ["{}", "null", "1", '"a"', "[]", "{%s:{}}" % A, "{%s:{}}" % A.replace("0x", ""), '{"0x1":{}}', '{"":{}}', "{%s:null}" % A,
                   "{%s:1}" % A, "{%s:[]}" % A, "{%s:[1]}" % A, "{%s:[1,2,null,{},{},%s]}" % (A, B), "{%s:[1,2,null,{},{},%s,1]}" % (A, B),
                   '{%s:{"foo":1}}' % A, '{%s:{"balance":1,"balance":1}}' % A, '{%s:{"state_diff":1}}' % A,
                   '{%s:{"movePrecompileToAddress":null,"MovePrecompileToAddress":null}}' % A, "{%s:{},%s:{}}" % (A, A),
                   '{"%s":{}}' % ("g" * 40), "{%s:{}, %s:5}" % (A, B), "{%s:true}" % A,
                   *('{%s:{"%s":%s}}' % (A, name, value) for name, values in STATE_FIELDS.items() for value in values)]
PERCENTILES = ["[]", "null", "[1]", "[1.5,2]", "[0,100]", "[-1]", "[-0]", "[-0.0]", "[1e2]", "[1E-3]", "[0.1,33.333333333333336]",
               "[1e400]", "[1e-400]", "[null]", '["1"]', "[true]", "[[]]", "[18446744073709551616]", "[18446744073709551615]", "1",
               '"a"', "{}", "true", "[1,]", "[1 2]", "[01]", "[1.]", "[NaN]"]
FILTERS = {
    "fromBlock": R.NUMBERS, "toBlock": R.NUMBERS, "blockHash": R.HASHES,
    "address": [*ADDRESSES, "[%s]" % A, "[%s,%s]" % (B, A), "[%s,%s]" % (A, A), "[%s,null]" % A, "[null]", "[1]", '["0x1"]', "[%s]" % BYTES20,
                "[%s,1]" % A],
    "topics": ["[]", "null", "[%s]" % H, "[null,%s]" % H, "[[%s]]" % H, "[[%s,%s],null,[],%s]" % (H, H, H), "[[null]]", "[[%s,null]]" % H,
               "[null,null,null,null]", "[null,null,null,null,null]", "[%s,%s,%s,%s,%s]" % (H, H, H, H, H), H, "1", "{}", "[1]", '["0x1"]',
               '[["0x1"]]', "[{}]", "[[[]]]", "[true]", "[%s]" % str([7] * 32), "[[1,2]]", '[""]'],
}
FILTER_WHOLE = ["{}", "null", "1", '"a"', "[]", "[1]", "true", '{"foo":1}', '{"from":1}', '{"blockHash":%s,"fromBlock":"0x1"}' % H,
                '{"fromBlock":"0x1","blockHash":%s}' % H, '{"toBlock":"latest","blockHash":%s}' % H, '{"fromBlock":null,"blockHash":%s}' % H,
                '{"fromBlock":"0x5","toBlock":"0x1"}', '{"fromBlock":"0x1","toBlock":"0x5","address":%s,"topics":[%s]}' % (A, H),
                '{"FromBlock":"0x1"}', '{"blockHash":null,"toBlock":"0x1"}',
                *('{"%s":null,"%s":null}' % (name, name) for name in ("fromBlock", "toBlock", "blockHash", "address", "topics"))]


def both(name, values, extra=""):
    """Each value as the first element of an array and as the named parameter."""
    for value in values:
        yield "[%s%s]" % (value, extra)
        yield '{"%s":%s}' % (name, value)


def objects(fields):
    return ['{"%s":%s}' % (name, value) for name, values in fields.items() for value in values]


def simulations(method):
    """All of them for eth_call; for eth_estimateGas, which has the same readers, one in seven."""
    requests = WHOLE + objects(FIELDS) + objects(OTHERS) + ["{%s}" % part for part in SIDECAR]
    state = "state_overrides" if method == CALL else "state_override"
    rows = ["[%s]" % request for request in requests]
    rows += ['{"request":%s}' % request for request in requests]
    rows += ["[{},%s]" % block for block in R.IDS]
    rows += ['{"request":{},"block_id":%s}' % block for block in R.IDS]
    rows += ["[{},null,%s]" % value for value in STATE_OVERRIDES]
    rows += ['{"request":{},"%s":%s}' % (state, value) for value in STATE_OVERRIDES]
    if method == CALL:
        rows += ["[{},null,null,%s]" % value for value in BLOCK_OVERRIDES]
        rows += ['{"request":{},"block_overrides":%s}' % value for value in BLOCK_OVERRIDES]
    else:
        rows = rows[::7]
    yield from ("null", "[]", "[ ]", "{}", "1", '"a"', "true", "[ {} ]", "[{} , null , null , null ]", "[{},null,null,null,null]",
                "[{},null,null,null,zz]", "[{},null,null,1]", "[{},1]", "[{},null,1]", ' "zz"', '{"x":1}', '{"request":{},"request":{}}',
                '{"Request":{}}', '{"request":{},"x":1}', '{"request":{},"block":1}')
    for name in ("blockId", "block_id", "stateOverrides", "state_overrides", "stateOverride", "state_override", "blockOverrides", "block_overrides"):
        yield '{"request":{},"%s":7}' % name
        yield '{"request":{},"%s":null}' % name
        yield '{"request":{},"%s":null,"%s":null}' % (name, name)
        other = name.replace("_o", "O").replace("_i", "I") if "_" in name else name.replace("O", "_o").replace("I", "_i")
        yield '{"%s":null,"request":{},"%s":null}' % (name, other)
    yield from rows


def fees():
    good = '"0x1","0x5"'
    yield from ("null", "[]", "[ ]", "{}", "1", '"a"', "[1]", '["0x1"]', "[ 1 , \"latest\" , [ 1 ] ]", "[%s]" % good, "[%s,null,1]" % good,
                "[%s,[1],1]" % good, "[%s,[1],zz]" % good)
    yield from ("[%s,%s]" % (count, '"0x5"') for count in QUANTITIES)
    yield from ('{"block_count":%s,"newest_block":"0x5"}' % count for count in QUANTITIES)
    yield from ('["0x1",%s]' % block for block in R.NUMBERS)
    yield from ('{"block_count":"0x1","newest_block":%s}' % block for block in R.NUMBERS)
    yield from ("[%s,%s]" % (good, rewards) for rewards in PERCENTILES)
    yield from ('{"block_count":"0x1","newest_block":"0x5","reward_percentiles":%s}' % rewards for rewards in PERCENTILES)
    yield '{"blockCount":1,"newestBlock":"latest","rewardPercentiles":[1]}'
    yield '{"newest_block":"0x5","reward_percentiles":[1],"x":1,"block_count":1}'
    yield '{"block_count":1}'
    yield '{"newest_block":"0x5"}'
    yield '{"block_count":1,"newest_block":"0x5","rewardPercentile":7}'
    for name, other, value in (("block_count", "blockCount", 1), ("newest_block", "newestBlock", '"0x5"'), ("reward_percentiles", "rewardPercentiles", "null")):
        for one, two in ((name, name), (name, other), (other, name)):
            yield '{"%s":%s,"%s":%s}' % (one, value, two, value)


def logs():
    yield from ("null", "[]", "[ ]", "1", '"a"', "{}", '{"x":1}', "[{},1]", "[{},zz]", '{"filter":{},"filter":{}}', '{"filter":{},"x":1}', '{"Filter":{}}')
    yield from both("filter", FILTER_WHOLE + objects(FILTERS))


def sends():
    yield from ("null", "[]", "[ ]", "1", '"a"', "{}", '{"x":1}', '["0x11",1]', "[ [1 , 2] ]", '{"bytes":"0x11","bytes":"0x11"}', '{"bytes":"0x11","x":1}',
                '{"Bytes":"0x11"}')
    yield from both("bytes", DATA)


def requests():
    for method, params in ((CALL, simulations(CALL)), (ESTIMATE, simulations(ESTIMATE)), (FEES, fees()), (LOGS, logs()),
                           (SEND, sends())):
        yield method, None
        for text in params:
            yield method, text


# One changed byte each, and the request that is read otherwise.
CONTROLS = [
    ("the name of the sender is `From` (0x299fc21)", {0x299FC23: ord("F")}, CALL, '[{"from":%s}]' % A),
    ("bytes start with 0X (0x167aff9)", {0x167AFFD: 0x58}, SEND, '["0x1122"]'),
    ("no sign in a number (0x143e206)", {0x143E209: 0x2A}, FEES, '["0x1","0x+5"]'),
    ("a text of 64 letters is a hash (0x26e38cf)", {0x26E38D2: 64}, CALL, '[{},"0x%s"]' % ("22" * 32)),
    ("at most three topics (0x26e8732)", {0x26E873A: 3}, LOGS, '[{"topics":[null,null,null,null]}]'),
]


def short(reply):
    return reply if '"error"' not in reply else "refused: " + json.loads(reply)["error"]["data"]


def main():
    image = X.load_image()
    node = Node(image)
    rows = [[*row, node.ask(*row)] for row in dict.fromkeys(requests())]
    text = "[\n" + ",\n".join(json.dumps(row) for row in rows) + "\n]\n"
    if "--write" in sys.argv:
        (HERE / "vectors.json").write_text(text)
    require((HERE / "vectors.json").read_text() == text, "vectors.json")
    texts = {}
    for method, (closure, poll) in METHODS.items():
        replies = [json.loads(row[2]) for row in rows if row[0] == method]
        errors = [reply["error"] for reply in replies if "error" in reply]
        broken = [error for error in errors if error["code"] == -32700]
        require(all((error["code"], error["message"]) == (-32602, "Invalid params") and "data" in error
                    for error in errors if error not in broken), "refusals of " + method)
        for error in errors:
            place = re.sub(r" at line 1 column \d+$", "", error.get("data", "not JSON: " + error["message"]))
            texts.setdefault(re.sub(r'"([^"\\]|\\.)*"|-?\d[\d.]*|`(true|false)`', "#", place), []).append(method)
        print("%-23s closure %#x poll %#x: %4d requests, %3d received, %3d refused, %2d not JSON" % (
            method, closure, poll, len(replies), len(replies) - len(errors), len(errors) - len(broken), len(broken)))
    print("requests:", len(rows))
    print("refusals, with # for a value and without the place:")
    for text, methods in sorted(texts.items()):
        print("  %4d %s" % (len(methods), text))
    print("changes to the target:")
    for name, patches, method, params in CONTROLS:
        expected = next(row[2] for row in rows if row[:2] == [method, params])
        found = Node(image, patches).ask(method, params)
        require(found != expected, "not noticed: " + name)
        print("  %s: %s\n    before: %s\n    after:  %s" % (name, method, short(expected), short(found)))


if __name__ == "__main__":
    main()

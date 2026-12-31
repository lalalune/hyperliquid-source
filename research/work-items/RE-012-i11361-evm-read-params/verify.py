#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-012 #11361: parameters of the 11 /evm methods that read blocks and transactions, in node #115.

The request text goes through the POST /evm handler 0x2e3cb60 into the closure of the method, as in
RE-012-i11361-evm-state-replies. A refusal is the whole reply. When the parameters are accepted, the
poll of the method is entered with them in its state, and this script reads them there.
Writes vectors.json with --write; otherwise compares with it. Prints observations.txt.
"""
import importlib.util
import json
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("state", HERE.parent / "RE-012-i11361-evm-state-replies/verify.py")
V = importlib.util.module_from_spec(spec)
spec.loader.exec_module(V)
S, X, require = V.S, V.X, V.require


class Accepted(Exception):
    pass


NUMBER, HASH0, HASH, BLOCK, INDEX20, INDEX30 = "number", "hash+0", "hash+10", "block", "index+20", "index+30"
# Method: closure, poll, and where the poll has the parameters.
METHODS = {
    "eth_getBlockByNumber": (0x2D038E0, 0x2A24880, (NUMBER, "full")),
    "eth_getBlockByHash": (0x2D03830, 0x2A23350, (HASH0, "full")),
    "eth_getBlockReceipts": (0x2D03410, 0x2A238E0, (BLOCK,)),
    "eth_getBlockTransactionCountByNumber": (0x2D03360, 0x2A29310, (NUMBER,)),
    "eth_getBlockTransactionCountByHash": (0x2D03990, 0x2A28C80, (HASH,)),
    "eth_getTransactionByBlockNumberAndIndex": (0x2D034C0, 0x2A29D30, (NUMBER, INDEX20)),
    "eth_getTransactionByBlockHashAndIndex": (0x2D03620, 0x2A29760, (HASH, INDEX30)),
    "eth_getTransactionByHash": (0x2D03780, 0x2A267A0, (HASH,)),
    "eth_getTransactionReceipt": (0x2D03570, 0x2A26D40, (HASH,)),
    "eth_getSystemTxsByBlockNumber": (0x2D036D0, 0x2A288E0, (NUMBER,)),
    "eth_getSystemTxsByBlockHash": (0x2D03AF0, 0x2A28300, (HASH,)),
}
FULL = {"eth_getBlockByNumber": None, "eth_getBlockByHash": None}
V.METHODS.update({method: row[0] for method, row in METHODS.items()})


class Node(V.Node):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        for _, poll, _ in METHODS.values():
            self.m.slots[poll] = self.m.calls[poll] = self.accepted
            self.m.real = S.Without(self.m.real, poll)
        self.native = self.m.real

    def fresh(self):
        super().fresh()
        self.m.memory.put_bytes(V.ENTRY + 0x28, struct.pack("<Q", 1))    # an asynchronous method
        self.m.memory.write(V.CTX, 8, 100)

    def accepted(self, m):
        self.found = m.memory.bytes_at(m.regs[X.RSI], 0x400)
        raise Accepted

    def words(self, at):
        tag, number = struct.unpack_from("<2Q", self.found, at)
        name = ("latest", "finalized", "safe", "earliest", "pending", "number")[tag]
        return f"{name} {number}" if tag == 5 else name

    def parameters(self):
        for part in METHODS[self.method][2]:
            if part == NUMBER:
                yield self.words(0)
            elif part in (HASH0, HASH):
                at = 0x10 if part == HASH else 0
                yield "hash " + self.found[at:at + 32].hex()
            elif part == BLOCK:
                yield self.words(8) if self.found[0] else "hash " + self.found[2:34].hex()
            elif part == "full":
                yield "full %d" % self.found[FULL[self.method]]
            else:
                yield "index %d" % struct.unpack_from("<Q", self.found, 0x20 if part == INDEX20 else 0x30)

    def ask(self, method, params):
        try:
            return super().ask(V.State(), method, params)
        except Accepted:
            return ", ".join(self.parameters())


H = bytes(range(1, 33)).hex()
BYTES = list(range(1, 33))
NUMBERS = ['"0x1234"', '"latest"', '"finalized"', '"safe"', '"earliest"', '"pending"', '"LATEST"', '"0X5"', '"0x"', '"0x+5"',
           '"0xg"', '"5"', '""', '"zz"', '"0xffffffffffffffff"', '"0x10000000000000000"', "1", "-1", "null", "true", "[]", "{}",
           ' "zz"', '"0x\\u0031"']
HASHES = ['"0x%s"' % H, '"%s"' % H, '"0X%s"' % H, '"0x%s"' % H.upper(), '"0x%s"' % H[:-1], '"0x%s00"' % H, '"0x%sg"' % H[:-1],
          '"0x1"', '""', '"latest"', "1", "null", "true", "{}", str(BYTES), str(BYTES[1:]), str(BYTES + [1]),
          str(BYTES[1:] + [256]), str(BYTES[1:] + [-1]), str(BYTES)[:-1] + ',"1"]', str(BYTES)[:-1] + ",[]]",
          str(BYTES)[:-1] + ",256]", str(BYTES[1:])[:-1] + ",-0]", str(BYTES[1:])[:-1] + ",1.0]"]
INDICES = ['"0x77"', '"119"', "119", "0", '"0"', '"0x"', '""', '"zz"', '"0xg"', '"0X1"', '"+1"', '"0x+1"', '"-1"', '" 1"',
           '"0xffffffffffffffff"', '"0x10000000000000000"', '"18446744073709551616"', "18446744073709551615",
           "18446744073709551616", "-1", "-0", "1.0", "1e0", "null", "true", "[]", "{}"]
FULLS = ["true", "false", "null", "1", '"true"', "{}", "[]"]
IDS = [block for block in dict.fromkeys(V.BLOCKS + NUMBERS) if block != "null,1"] + [
    '{"blockHash":"0x%s","requireCanonical":false}' % H, '{"blockHash":%s}' % BYTES, '{"blockNumber":"0x7"}',
    '{"blockNumber":null}', '{"blockNumber":"zz"}']
KINDS = {NUMBER: ("number", NUMBERS), HASH0: ("hash", HASHES), HASH: ("hash", HASHES), BLOCK: ("block_id", IDS),
         "full": ("full", FULLS), INDEX20: ("index", INDICES), INDEX30: ("index", INDICES)}


def requests():
    for method, (_, _, parts) in METHODS.items():
        kinds = [KINDS[part] for part in parts]
        good = [values[0] for _, values in kinds]
        for params in (None, "[]", "[ ]", "null", "{}", "1", '"a"', "[ %s ]" % " , ".join(good), "[%s,1]" % ",".join(good),
                       "[%s,null]" % ",".join(good), "[%s]" % ",".join(good[:1])):
            yield method, params
        for place, (name, values) in enumerate(kinds):
            def around(value):
                return good[:place] + [value] + good[place + 1:]
            for value in values:
                yield method, "[%s]" % ",".join(around(value))
                yield method, "{%s}" % ",".join('"%s":%s' % (kind[0], v) for kind, v in zip(kinds, around(value)))
            pairs = ['"%s":%s' % (kind[0], value) for kind, value in zip(kinds, good)]
            yield method, "{%s}" % ",".join(pairs[:place] + pairs[place + 1:])
            yield method, "{%s}" % ",".join(pairs + pairs[place:place + 1])
            yield method, "{%s}" % ",".join(reversed(pairs))
            yield method, '{"x":[1],%s}' % ",".join(pairs)
            upper = name.replace("block_id", "blockId") if "_" in name else name.capitalize()
            yield method, "{%s}" % ",".join(pairs).replace('"%s"' % name, '"%s"' % upper)


def find_full(node):
    """The offset of the flag `full`: the only byte that differs is 1 for true and 0 for false."""
    for method, first in ("eth_getBlockByNumber", '"0x1234"'), ("eth_getBlockByHash", '"0x%s"' % H):
        found = []
        for value in ("true", "false"):
            FULL[method] = 0
            node.ask(method, "[%s,%s]" % (first, value))
            found.append(node.found)
        changed = [(at, *pair) for at, pair in enumerate(zip(*found)) if pair[0] != pair[1]]
        require(len(changed) == 1 and changed[0][1:] == (1, 0), "full of " + method)
        FULL[method] = changed[0][0]


# One changed byte each, and the request that is read otherwise.
CONTROLS = [
    ("the tag of `earliest` is 4 (0x143e17d)", {0x143E17E: 4}, "eth_getBlockByNumber", '["earliest",true]'),
    ("no sign in a number (0x143e206)", {0x143E209: 0x2A}, "eth_getBlockByNumber", '["0x+5",true]'),
    ("a hash of 31 numbers (0x2694540)", {0x2694543: 31}, "eth_getTransactionByHash", "[%s]" % BYTES),
    ("a text of 64 letters is a hash (0x26e38cf)", {0x26E38D2: 64}, "eth_getBlockReceipts", '["0x%s"]' % ("22" * 32)),
    ("an index in base 16 starts with 0X (0x26e65fe)", {0x26E6602: 0x58}, "eth_getTransactionByBlockNumberAndIndex",
     '["0x1234","0X1"]'),
]


def short(reply):
    return reply if reply[0] != "{" else "refused: " + json.loads(reply)["error"]["data"]


def main():
    image = X.load_image()
    node = Node(image)
    find_full(node)
    rows = [[*row, node.ask(*row)] for row in dict.fromkeys(requests())]
    text = "[\n" + ",\n".join(json.dumps(row, sort_keys=True) for row in rows) + "\n]\n"
    if "--write" in sys.argv:
        (HERE / "vectors.json").write_text(text)
    require((HERE / "vectors.json").read_text() == text, "vectors.json")
    for row in rows:
        if row[2][0] == "{":
            error = json.loads(row[2])["error"]
            require((error["code"], error["message"]) == (-32602, "Invalid params") and "data" in error, row)
    for method, (closure, poll, _) in METHODS.items():
        part = [row[2] for row in rows if row[0] == method]
        refused = sum(reply[0] == "{" for reply in part)
        print("%-39s closure %#x poll %#x: %3d requests, %2d received, %2d refused" % (
            method, closure, poll, len(part), len(part) - refused, refused))
    print("requests:", len(rows))
    print("eth_getTransactionByBlockNumberAndIndex:")
    for method, params, reply in rows:
        if method == "eth_getTransactionByBlockNumberAndIndex" and params and "[" in params[:2]:
            print("  %s: %s" % (params, short(reply)))
    print("changes to the target:")
    for name, patches, method, params in CONTROLS:
        expected = next(row[2] for row in rows if row[:2] == [method, params])
        found = Node(image, patches).ask(method, params)
        require(found != expected, "not noticed: " + name)
        print("  %s: %s\n    before: %s\n    after:  %s" % (name, method, short(expected), short(found)))


if __name__ == "__main__":
    main()

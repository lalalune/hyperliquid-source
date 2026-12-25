"""The real state commit 0x38c3240 of node #115 under the transactions of RE-011-i3918-transaction-execution.

There the commit is a Python hook. Here its own code runs, with the account writer 0x38c2a40, the element encoders and the
BLAKE3 expansion 0x36c6100. Python answers the database only: the reads it answered before, one read of a code row, three
stores, two deletes of a key, the scan of a prefix and the delete of what it found."""
import hashlib
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-011-i3918-transaction-execution"))
from node import ACCOUNT, CODE, COMMIT_SLOT, STORAGE, Node, keccak256, le, q  # noqa: E402
from machine import RAX, RCX, RDI, RDX, RSI  # noqa: E402

TABLE, LANES, COUNT, SIZE = 0x908, 0xF8, 0x8F8, 0x800
TABLES = (0, TABLE, 2 * TABLE)                  # accounts, contracts, storage, from the start of the EVM state
CHANGE_ACCOUNT, CHANGE_CODE, CHANGE_SLOT = 0x3C28D80, 0x3C28A90, 0x3C287D0
HOOKS = dict(code_key=0x3D48680, code_row=0x3D5E960, put_account=0x3D49A60, put_code=0x3D48AF0, put_slot=0x3D49270,
             erase_account=0x3D4C310, erase_slot=0x3D4C6A0, scan=0x3D4A1F0, erase_rows=0x3D4C440)
NONE = 1 << 63


class Store:
    """Replaces the commit hook of a Node by hooks one level below, and starts the hashes from its rows."""

    def __init__(self, node):
        self.n, self.m, self.mem, self.log = node, node.m, node.mem, []
        n, m = node, node.m
        self.commit = m.relative[COMMIT_SLOT]
        del m.slots[self.commit]
        for name, at in HOOKS.items():
            m.hook(at, getattr(self, name))
        m.hook(CODE, self.read_code)
        m.import_slot(0x64E61B8, lambda m: None)                   # frees a pinned row
        self.handle = m.bump(0x100)
        self.mem.put_bytes(self.handle, bytes(0x100))
        self.mem.put_bytes(n.state + TABLE + 0x38, q(self.handle))
        rows = n.accounts, n.storage, n.codes
        n.accounts, n.storage, n.codes = {}, {}, {}
        for digest, code in rows[2].items():
            m.call(CHANGE_CODE, n.state + TABLES[1], self.cell(digest), self.cell(q(self.arc(code))))
        for who, (nonce, balance, code) in rows[0].items():
            record = le(balance) + (keccak256(code) if code else keccak256(b"")) + q(nonce)
            m.call(CHANGE_ACCOUNT, n.state, self.cell(who), self.cell(record))
        for (who, slot), value in rows[1].items():
            if value:
                m.call(CHANGE_SLOT, n.state + TABLES[2], self.cell(le(slot) + who), self.cell(le(value)))
        assert n.accounts.keys() == rows[0].keys() and n.codes == rows[2], "rows"
        self.log.clear()

    def cell(self, data):
        at = self.m.bump(len(data) + 8)
        self.mem.put_bytes(at, data.ljust(len(data) + 8, b"\0"))
        return at

    def arc(self, code):
        """The shared code object that the read hook of the transaction packet builds."""
        n, out = self.n, self.m.bump(64)
        digest = keccak256(code)
        n.codes[digest] = code
        m = self.m
        regs = m.regs[:]
        m.regs[RDI], m.regs[RDX] = out, self.cell(digest)
        n.h_code(m)
        m.regs = regs
        del n.codes[digest]
        return self.mem.read(out + 8, 8)

    def read_code(self, m):
        if self.mem.bytes_at(m.regs[RDX], 32) in self.n.codes:
            return self.n.h_code(m)
        self.mem.put_bytes(m.regs[RDI], q(5, 0))
        m.regs[RAX] = m.regs[RDI]

    # -- the existence test of a code row: absent is (2^63, 0), present (2^63, pointer)
    def code_key(self, m):
        self.wanted = self.mem.bytes_at(m.regs[RDX], 32)
        self.mem.put_bytes(m.regs[RDI], q(0, 1, 0))
        m.regs[RAX] = m.regs[RDI]

    def code_row(self, m):
        assert m.regs[RSI] == 0, "handle"
        self.mem.put_bytes(m.regs[RDI], q(NONE, int(self.wanted in self.n.codes), 0))
        m.regs[RAX] = m.regs[RDI]

    # -- stores: (table, {key, reference to the value})
    def put_account(self, m):
        row = self.mem.bytes_at(m.regs[RSI], 32)
        r = self.mem.bytes_at(struct.unpack_from("<Q", row, 24)[0], 72)
        digest = r[32:64]
        code = b"" if digest == keccak256(b"") else self.n.codes[digest]
        self.n.accounts[row[:20]] = [struct.unpack_from("<Q", r, 64)[0], int.from_bytes(r[:32], "little"), code]
        self.log.append("put account " + row[:20].hex())

    def put_code(self, m):
        digest = self.mem.bytes_at(m.regs[RSI], 32)
        arc = self.mem.read(self.mem.read(m.regs[RSI] + 32, 8), 8)
        code = self.mem.bytes_at(self.mem.read(arc + 0x38, 8), self.mem.read(arc + 0x50, 8))
        assert keccak256(code) == digest, "code"
        self.n.codes[digest] = code
        self.log.append("put code " + digest.hex())

    def slot_key(self, at):
        r = self.mem.bytes_at(at, 52)
        return r[32:], int.from_bytes(r[:32], "little")

    def put_slot(self, m):
        key = self.slot_key(m.regs[RSI])
        self.n.storage[key] = self.mem.read(self.mem.read(m.regs[RSI] + 0x38, 8), 32)
        self.log.append("put slot %s %x" % (key[0].hex(), key[1]))

    def erase_account(self, m):
        who = self.mem.bytes_at(m.regs[RSI], 20)
        self.n.accounts.pop(who, None)
        self.log.append("erase account " + who.hex())

    def erase_slot(self, m):
        key = self.slot_key(m.regs[RSI])
        self.n.storage.pop(key, None)
        self.log.append("erase slot %s %x" % (key[0].hex(), key[1]))

    def scan(self, m):
        """(result, table + 0x20, prefix, its length): the rows under the prefix, 96 bytes each, tag 0 when readable."""
        out, prefix = m.regs[RDI], self.mem.bytes_at(m.regs[RDX], m.regs[RCX])
        found = sorted((k, v) for k, v in self.n.storage.items() if k[0].startswith(prefix) and v)
        rows = b"".join((le(k[1]) + k[0]).ljust(64, b"\0") + le(v) for k, v in found)
        self.mem.put_bytes(out, q(5, 0, 0, 0, len(found), self.cell(rows) if rows else 8, len(found)))
        m.regs[RAX] = out
        self.log.append("scan %s: %d" % (prefix.hex(), len(found)))

    def erase_rows(self, m):
        _, at, _, end = struct.unpack("<4Q", self.mem.bytes_at(m.regs[RSI], 32))
        for row in range(at, end, 96):
            self.n.storage.pop(self.slot_key(row), None)
        self.log.append("erase %d rows" % ((end - at) // 96))

    def hashes(self):
        """Per table the elements, their bytes and SHA-256 of the 1,024 lanes."""
        out = []
        for at in TABLES:
            t = self.mem.bytes_at(self.n.state + at, TABLE)
            out.append((*struct.unpack_from("<2Q", t, COUNT), hashlib.sha256(t[LANES:LANES + SIZE]).hexdigest()))
        return out

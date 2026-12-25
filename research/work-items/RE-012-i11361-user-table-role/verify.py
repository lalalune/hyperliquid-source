#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-012 #11361: when /info `userRole` of node #115 answers `user` and when `missing`.

Reads the pinned ELF as data; nothing of it is executed. Interprets
- the role lookup 0x2b7cdb0 on states without agents, vaults and sub-accounts, whose user table (+0x14d8)
  has 0, 1 or 5 rows, and the reply writer behind 0x2f00c30;
- the accrual 0x2a8a8e0 for a user without a row, which adds one to the table (+0x968) for an amount of 0 too.
Checks sites.tsv: the 22 calls that insert a row in the layout of signed actions, as the packet
RE-015-i3921-cum-ledger-writers-115 found them, each with what it means for hl-node.
Served: the allocator, memcpy, memset, memcmp and bcmp.
"""
import csv
import importlib.util
import pathlib
import struct

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("data", HERE.parent / "RE-012-i11361-active-asset-data/verify.py")
A = importlib.util.module_from_spec(spec)
spec.loader.exec_module(A)
R, X, require = A.R, A.X, A.require

ROLE, HASH, ACCRUE, STRIDE, KEY = 0x2B7CDB0, 0x2B6E540, 0x2A8A8E0, 0x60, 0x48
SEEDS = 123, 987
USERS = [bytes([n]) * 20 for n in (0, 1, 14, 0x5D, 0xFF)]
ABSENT = [bytes([2]) * 20, bytes([14]) * 19 + b"\x0f", b"\x0f" + bytes([14]) * 19]


class World(A.World):
    def table(self, at, users):
        """An index map with a row for each user. The values are 0 but for a mark in the first word."""
        capacity = 8
        rows, tags = self.block(STRIDE * capacity), self.block(0x120) + 0x100
        control, owner = bytearray([255] * 32), self.state + at
        for i, user in enumerate(users):
            key = self.place(20)
            self.mem.put_bytes(key, user)
            self.m.run(HASH, {X.RDI: SEEDS[0], X.RSI: SEEDS[1], X.RDX: key})
            digest = self.m.regs[X.RAX]
            slot = next(s & 31 for s in range(digest, digest + 32) if control[s & 31] == 255)
            control[slot] = digest >> 57
            self.words(tags - 8 * (slot + 1), i)
            self.words(rows + STRIDE * i, digest, i)
            self.mem.put_bytes(rows + STRIDE * i + KEY, user)
        self.mem.put_bytes(tags, bytes(control) + bytes(control[:16]))
        self.words(owner, capacity, rows, len(users), tags, 31, 28 - len(users), len(users), *SEEDS)

    def role(self, user):
        self.state_blocks = set(self.heap.live)
        out, key = self.place(0x20), self.place(20)
        self.mem.put_bytes(key, user)
        self.m.run(ROLE, {X.RDI: out, X.RSI: self.state, X.RDX: key})
        return self.mem.read(out, 1), self.body(33, self.mem.bytes_at(out, 0x18))

    def accrue(self, user, amount):
        key = self.place(20)
        self.mem.put_bytes(key, user)
        self.m.run(ACCRUE, {X.RDI: self.state, X.RSI: key, X.RDX: amount & 2**64 - 1, X.RCX: 0, X.R8: 0})
        _, rows, count = struct.unpack("<3Q", self.mem.bytes_at(self.state + 0x968, 24))
        return [(self.mem.bytes_at(rows + STRIDE * i + KEY, 20), self.mem.read(rows + STRIDE * i + 0x18, 8)) for i in range(count)]


def roles(image, patches=None):
    found = []
    for count in (0, 1, 5):
        for user in USERS + ABSENT:
            world = World(image, [None], patches)
            world.table(0x14D8, USERS[:count])
            found.append((count, user, *world.role(user)))
    return found


def accruals(image, patches=None):
    found = []
    for known in ([], USERS[:3]):
        for user, amount in (USERS[3], 0), (USERS[3], 9_999), (USERS[3], 25_000), (USERS[0], 0):
            world = World(image, [None], patches)
            world.table(0x968, known)
            found.append((len(known), user, amount, world.accrue(user, amount)))
    return found


CONTROLS = [
    (0x2B7CFE8 + 1, 0x85, "the table is read only when it is empty"),
    (0x2B7D005 + 4, 0x40, "the key at another place of the row"),
    (0x2B7D027 + 1, 0x00, "a user with a row is missing"),
]


def main():
    image = X.load_image()
    found = roles(image)
    for count, user, tag, body in found:
        require((body == '{"role":"user"}') == (user in USERS[:count]), "a row makes a user")
        require(body in ('{"role":"user"}', '{"role":"missing"}'), body)
        print(f"{count} rows, 0x{user.hex()}: tag {tag} {body}")
    added = accruals(image)
    for count, user, amount, rows in added:
        require(user in [key for key, _ in rows], "the accrual leaves a row")
        print(f"accrual of {amount} for 0x{user.hex()[:8]}.. with {count} rows:", ", ".join(f"0x{k.hex()[:8]}..={v}" for k, v in rows))
    for at, value, name in CONTROLS:
        require(image.blob[image.offset(at)] != value, name)
        try:
            same = roles(image, {at: value}) == found
        except (X.EvidenceError, X.Halt, X.Panicked, R.Fail, SystemExit):
            same = False
        require(not same, "rejected: " + name)
        print(f"control {at:#x}={value:#x}, {name}: rejected")
    created = HERE.parent / "RE-015-i3921-cum-ledger-writers-115/created.tsv"
    calls = [line.split("\t")[:2] for line in created.read_text().splitlines()]
    calls = [tuple(row) for row in calls if row[0].startswith("0x") and int(row[0], 16) < 0x3000000]
    with open(HERE / "sites.tsv", newline="") as file:
        sites = list(csv.DictReader(file, delimiter="\t"))
    require([(row["function"], row["call"]) for row in sites] == calls, "sites.tsv has every call")
    require(all(row["whose row"] and row["hl-node"] for row in sites), "each call is judged")
    print(len(sites), "calls insert a row")


if __name__ == "__main__":
    main()

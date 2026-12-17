#!/usr/bin/env python3
"""RE-011 #3929: interpreted replay of what node #115 does with a withdrawal after it was requested.

Static only. The pinned ELF is read and interpreted by tools/x86_115.py; it is never executed. Each scenario starts
from an empty Bridge2 image and sends a sequence of steps through the target bytes of

    0x44d83f0  open a withdrawal          0x44d7b10  vote that Ethereum finalized it
    0x44d7210  sign a withdrawal          0x44d7860  remove old finished deposits and withdrawals

with all callees, except the stubs of RE-011-node115-bridge-deposit-votes and three of 0x44d7210: the request hash
0x4526e40 (its argument is checked), the Agent digest 0x46e1cb0, and the ECDSA recovery 0x1536a90, which returns the
address that the scenario gives. The state is read back from the maps that the native code built.

Without --write the derived table must equal oracle.tsv, which src/bridge/tests/withdrawal_votes_emulated.rs replays
on the Rust model.

    python3 research/work-items/RE-011-node115-bridge-withdrawal-votes/verify.py [--write]
"""

import argparse
import importlib.util
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
spec = importlib.util.spec_from_file_location(
    "deposit_votes", HERE.parent / "RE-011-node115-bridge-deposit-votes/verify.py")
V = importlib.util.module_from_spec(spec)
spec.loader.exec_module(V)

from x86_115 import R8, R9, RCX, RDI, RDX, RSI, load_image  # noqa: E402

ORACLE = HERE / "oracle.tsv"
OPEN, SIGN, FINALIZE, PRUNE = 0x44D83F0, 0x44D7210, 0x44D7B10, 0x44D7860
REQUEST_HASH, AGENT_DIGEST, SLOT_RECOVER = 0x4526E40, 0x46E1CB0, 0x64E0AD8
BRIDGE, HISTORY, ACTION, OUT = V.BRIDGE, V.HISTORY, V.ACTION, V.OUT
DIGEST = bytes(range(32))
CHAIN = 3
START_BALANCE = 10 ** 18


class Bridge(V.Bridge):
    def __init__(self, image, relative, validators, patches=None):
        super().__init__(image, relative, [power for power, _ in validators], (), 0.0, patches)
        for hook, target in ((self.request_hash, REQUEST_HASH), (self.digest, AGENT_DIGEST),
                             (self.recover, relative[SLOT_RECOVER])):
            self.m.calls[target] = self.m.slots[target] = hook
        for ring in (0x98, 0xD0, 0x1A0):
            self.mem.write(BRIDGE + ring + 8, 8, 0x10)
        self.mem.write(BRIDGE + 0x1C8, 8, START_BALANCE)
        self.set_validators(validators)

    def set_validators(self, validators):
        """Rows of (stake, signer). The key of a row is its position."""
        self.set_powers([power for power, _ in validators])
        for index, (_, signer) in enumerate(validators):
            self.mem.put_bytes(V.ROWS + 0x68 * index + 0x40, V.address(signer))

    def request_hash(self, m):
        record, (user, dest, usd, nonce) = self.mem.bytes_at(m.regs[RSI], 0x40), self.request
        if (record[0], record[1:21], record[21:41], record[48:64], m.regs[RDX]) != (
                5, V.address(user), V.address(dest), struct.pack("<QQ", usd, nonce), CHAIN):
            raise V.Failure("signed request differs from the action")
        self.mem.put_bytes(m.regs[RDI], bytes(0x40))

    def digest(self, m):
        self.mem.put_bytes(m.regs[RDI], b"\0" + DIGEST)

    def recover(self, m):
        if (self.mem.bytes_at(m.regs[RSI], 65), self.mem.bytes_at(m.regs[RDX], 32)) != (self.signature, DIGEST):
            raise V.Failure("recovery arguments")
        self.recoveries += 1
        ok = self.recovered != 0
        self.mem.put_bytes(m.regs[RDI], b"\0" + V.address(self.recovered) if ok else b"\1" + bytes(15))

    def result(self):
        status = self.mem.read(OUT, 2)
        if status == 0x154:
            return "0x154:%d" % self.mem.read(OUT + 8, 8)
        return "ok" if status == V.OK_WORD else "%#x" % status

    def step(self, kind, *args):
        mem, run = self.mem, self.m.run
        mem.put_bytes(OUT, bytes(0x70))
        if kind == "open":
            user, dest, usd, nonce = args
            mem.put_bytes(ACTION, V.address(user) + V.address(dest))
            run(OPEN, {RDI: BRIDGE, RSI: ACTION, RDX: ACTION + 20, RCX: usd, R8: nonce})
            return "ok"
        if kind == "prune":
            mem.put_bytes(V.TIME, struct.pack("<iII", *args[0]))
            run(PRUNE, {RDI: BRIDGE, RSI: V.TIME})
            return "ok"
        if kind == "deposit":
            block, log_index, time = args
            return self.vote("V", 1, (block, 5, log_index, 0x44, 0), 6_000_000, 0x42, time)[0]
        voter, user, dest, usd, nonce, *rest = args
        mem.put_bytes(V.SIGNER, V.address(voter))
        if kind == "sign":
            byte, self.recovered = rest
            self.request, self.signature, self.recoveries = args[1:5], bytes([byte]) * 65, 0
            mem.put_bytes(ACTION, struct.pack("<QQ", usd, nonce) + self.signature + bytes(7)
                          + V.address(user) + V.address(dest))
            run(SIGN, {RDI: OUT, RSI: BRIDGE, RDX: CHAIN, RCX: V.SIGNER, R8: ACTION, R9: HISTORY})
            result = self.result()
            if self.recoveries != (not result.startswith("0x154")):
                raise V.Failure("order of the amount check and the recovery")
            return result
        hash_byte, time = rest
        mem.put_bytes(V.TIME, struct.pack("<iII", *time))
        mem.put_bytes(ACTION, bytes([hash_byte]) * 32 + struct.pack("<QQ", nonce, usd)
                      + V.address(user) + V.address(dest))
        run(FINALIZE, {RDI: OUT, RSI: BRIDGE, RDX: ACTION, RCX: V.SIGNER, R8: HISTORY, R9: V.TIME})
        result = self.result()
        if result == "ok" and mem.read(OUT + 2, 1) == 1:
            return "decided:%d" % set_of_one(mem.bytes_at(OUT + 3, 32))
        return result

    def state(self):
        mem = self.mem

        def request_key(row):
            return "%d.%d" % (mem.read(row + 8, 1), mem.read(row, 8))

        pending = []
        for row in self.row_rings(BRIDGE + 0x98, 0x68):
            signed = "open" if mem.read(row + 0x20, 8) else "signed:%d:%d" % (
                mem.read(row + 0x28, 8), mem.read(row + 0x30, 1))
            terms = []
            for value in self.row_rings(row + 0x48, 0x60):
                signatures = self.ring(value + 0x20, 0x68)
                if any(len(set(r[32:97])) != 1 for r in signatures) or self.ring(value + 0x40, 72):
                    raise V.Failure("signature row")
                terms.append("%d:%d=%s" % (mem.read(value, 8), mem.read(value + 8, 1),
                                           "+".join("%d#%d" % (r[0] - 0x80, r[32]) for r in signatures)))
            pending.append("%s[%s]%s" % (request_key(row), signed, ",".join(terms)))
        votes = []
        for row in self.row_rings(BRIDGE + 0xD0, 0x68):
            if mem.read(row + 0x40, 1) != 1:
                raise V.Failure("a decided entry was kept")
            votes.append("%s=%s" % (request_key(row), ",".join(
                "%d:%s" % (set_of_one(mem.bytes_at(value, 32)),
                           "+".join(str(r[0] - 0x80) for r in self.ring(value + 0x20, 32)))
                for value in self.row_rings(row + 0x20, 0x60))))
        finished = ["%s@%d/%d/%d" % ((request_key(row),) + struct.unpack("<iII", mem.bytes_at(row + 0x20, 12)))
                    for row in self.row_rings(BRIDGE + 0x1A0, 0x30)]
        deposits = ["%d.%d" % (mem.read(row, 8), mem.read(row + 0x10, 8))
                    for row in self.row_rings(BRIDGE + 0x160, 0x68)]
        return tuple(" ".join(rows) or "-" for rows in (pending, votes, finished, deposits)) + (
            str(mem.read(BRIDGE + 0x1D0, 8)), str(mem.read(BRIDGE + 0x1C8, 8)))


def set_of_one(data):
    byte, = set(data)
    return byte


U, W, D, E = 0x42, 0x41, 0x11, 0x12
T1, T2, T3 = (10, 20, 30), (10, 20, 31), (-5, 7, 0)
LIMIT = V.LIMIT
EVEN = ((100, 1), (100, 2), (100, 3))


def opened(user=U, dest=D, usd=900, nonce=7):
    return "open", user, dest, usd, nonce


def sign(voter, user=U, dest=D, usd=900, nonce=7, byte=None, recovered=None):
    return ("sign", voter, user, dest, usd, nonce, byte or 0x50 + voter, voter if recovered is None else recovered)


def final(voter, user=U, dest=D, usd=900, nonce=7, value=0x70, time=T1):
    return "final", voter, user, dest, usd, nonce, value, time


def powers(*stakes):
    return "set", tuple(zip(stakes, range(1, 10)))


def scenarios():
    """Yield (name, validators as (stake, signer), steps)."""
    yield "sign_to_quorum_and_late", EVEN, [opened()] + [sign(v) for v in (1, 2, 1, 3)] + [sign(1, byte=9)]
    yield "finalize", EVEN, [opened()] + [final(v) for v in (1, 1, 2, 3, 3)] + [sign(1)]
    yield "finalize_before_signed", EVEN, [opened(), sign(1), final(2), sign(2), final(1), final(3), sign(3)]
    yield "hashes_compete", EVEN, [opened(), final(1), final(2, value=0x71), final(3, value=0x72)] + [
        final(v, value=0x71) for v in (1, 3)]
    yield "terms_must_match", EVEN, [opened()] + [
        step(1, **change) for step in (sign, final)
        for change in ({"user": W}, {"nonce": 8}, {"dest": E}, {"usd": 901}, {"usd": 899}, {})]
    yield "nothing_open", EVEN, [sign(1), final(1), final(9)]
    yield "no_validators", (), [opened(), sign(1), final(1)]
    yield "strangers", EVEN, [opened(), sign(9), final(9), sign(9, nonce=8), final(9, nonce=8)]
    for usd in (0, 1, LIMIT - 1):
        yield "usd_%d" % usd, EVEN[:1], [opened(usd=usd), sign(1, usd=usd), final(1, usd=usd)]
    for usd in (LIMIT, (1 << 64) - 1):
        yield "usd_%d" % usd, EVEN[:1], [opened(), sign(9, usd=usd, recovered=0), final(9, usd=usd)]
    yield "recovery", EVEN, [opened(), sign(1, recovered=0), sign(1, recovered=2), sign(9, recovered=1),
                             sign(9, recovered=0), sign(9, nonce=8, recovered=2), sign(1)]
    yield "weights", ((67, 1), (33, 2), (0, 3)), [opened(), sign(3), sign(2), sign(1), final(3), final(2), final(1)]
    yield "weights_tie", ((66, 1), (33, 2), (0, 3)), [opened(), sign(1), final(1), sign(3), final(3), sign(2), final(2)]
    yield "weight_overflow", (((1 << 64) - 1, 1), (1, 2)), [opened(), sign(1), sign(2), final(1), final(2)]
    # Two keys with one signer. The later key votes, and both stakes count in the total.
    yield "shared_signer_small", ((90, 1), (10, 1), (5, 2)), [opened(), sign(1), final(1), sign(2), final(2)]
    yield "shared_signer_large", ((10, 1), (90, 1), (5, 2)), [opened(), sign(1), final(1)]
    # The stakes move between votes. Votes that are enough before a vote are not decided by it.
    for name, step in (("sign", sign), ("final", final)):
        yield "stake_moves_" + name, EVEN, [opened(), step(1), step(2), powers(100, 100, 10), step(2), step(3),
                                            powers(100, 100, 100), step(3)]
        yield "stake_leaves_" + name, EVEN, [opened(), step(1), powers(0, 100, 100), step(2), step(3)]
        yield "stake_back_" + name, EVEN, [opened(), step(1), step(2), powers(100, 100, 10), step(1),
                                           powers(100, 100, 100), step(1), step(3)]
    yield "signed_then_moved", EVEN, [opened(), sign(1), sign(2), sign(3), powers(1, 1, 900), sign(1, byte=3), final(3)]
    yield "opened_again", EVEN[:1], [opened(), final(1), opened(dest=E, usd=5), final(1),
                                     final(1, dest=E, usd=5, time=T3), opened(), sign(1)]
    yield "several", EVEN, [opened(W, nonce=9), opened(), opened(nonce=3), opened(W, nonce=1)] + [
        final(v, user, nonce=nonce) for v in (1, 2, 3) for user, nonce in ((U, 7), (W, 1), (U, 3))]
    finish = [step for nonce, time in ((1, T1), (2, T2), (3, T3)) for step in (
        opened(nonce=nonce), final(1, nonce=nonce, time=time))]
    for cutoff in (T1, T2, T3, (9, 99, 99), (10, 19, 99), (10, 20, 29), (10, 21, 0), (-5, 6, 9), (-6, 9, 9)):
        yield "prune_withdrawals_%d_%d_%d" % cutoff, EVEN[:1], finish + [("prune", cutoff), final(1, nonce=1)]
    deposits = [("deposit", *row) for row in (
        (105, 0, T1), (103, 1, T2), (103, 0, T3), (101, 0, T2), (109, 0, T2))]
    for cutoff in (T1, T2, T3, (10, 20, 29), (-5, 6, 9)):
        yield "prune_deposits_%d_%d_%d" % cutoff, EVEN[:1], deposits + [
            ("prune", cutoff), ("deposit", 104, 0, T1), ("deposit", 106, 0, T1), ("prune", (-9, 0, 0)),
            ("prune", T2)]
    yield "prune_keeps_open", EVEN, [opened(), sign(1), final(1), ("prune", (99, 0, 0)), final(2), final(3)]
    state = 0x3929
    for index in range(30):
        steps, open_rows = [], {}
        for _ in range(30):
            picks = []
            for _ in range(7):
                state = (state * 6364136223846793005 + 1442695040888963407) % (1 << 64)
                picks.append(state >> 40)
            row = (U, W)[picks[1] % 2], picks[1] // 2 % 3
            dest, usd = open_rows.get(row, (D, 900))
            if picks[2] % 9 == 0:
                dest, usd = (E, usd) if picks[3] % 2 else (dest, usd + 1)
            request = dict(user=row[0], dest=dest, usd=usd, nonce=row[1])
            voter, time = picks[4] % 4 + 1, (picks[5] % 5, picks[5] // 5 % 3, picks[5] // 15 % 3)
            kind = picks[0] % 10
            if row not in open_rows or kind == 0 and len(open_rows) < 2:
                if row not in open_rows:
                    open_rows[row] = (D, E)[picks[3] % 2], 900 + picks[3] // 2 % 2
                    steps.append(opened(row[0], *open_rows[row], row[1]))
            elif kind < 5:
                steps.append(sign(voter, **request, byte=picks[5] % 250 + 1,
                                  recovered=None if picks[6] % 12 else picks[6] // 12 % 4))
            elif kind < 9:
                steps.append(final(voter, **request, value=0x70 + (picks[6] % 4 == 0), time=time))
            else:
                steps.append(("prune", time))
        yield "mixed_%02d" % index, (EVEN, ((5, 1), (1, 2), (3, 3), (1, 4)), ((1, 1), (2, 2)))[index % 3], steps


COLUMNS = ("scenario", "validators", "step", "result", "pending", "final_votes", "finished", "deposits", "pruned",
           "balance")


def shown(value):
    return "/".join(map(str, value)) if isinstance(value, tuple) else str(value)


def rows(image, relative, patches=None, only=None):
    out = ["\t".join(COLUMNS)]
    for name, validators, steps in scenarios():
        if only and name != only:
            continue
        bridge = Bridge(image, relative, validators, patches)
        open_rows = set()
        for step in steps:
            if step[0] == "set":
                validators = step[1]
                bridge.set_validators(validators)
                continue
            if step[0] == "open":                        # withdraw3 never opens a request twice
                if (step[1], step[4]) in open_rows:
                    continue
                open_rows.add((step[1], step[4]))
            before = bridge.state()
            result = bridge.step(*step)
            after = bridge.state()
            if result.startswith("decided"):
                open_rows.discard((step[2], step[5]))
            if result.startswith("0x") and after != before:
                raise V.Failure("%s: a refused step changed the state" % name)
            out.append("\t".join((name, ",".join("%d:%d" % row for row in validators) or "-",
                                  " ".join(map(shown, step)), result) + after))
    return out


# (name, address, original bytes, patched bytes, scenario): each patch must change the table.
CONTROLS = (
    ("sign limit jae to ja", 0x44D727D, "0f83", "0f87", "usd_%d" % LIMIT),
    ("signer mismatch ignored", 0x44D7480, "74", "eb", "recovery"),
    ("sign miss word", 0x44D77C0, "66c7039400", "66c7039500", "terms_must_match"),
    ("final limit jae to ja", 0x44D7B50, "0f83", "0f87", "usd_%d" % LIMIT),
    ("final miss word", 0x44D7D90, "66c7039400", "66c7039500", "terms_must_match"),
    ("quorum tie", 0x422E25F, "92", "96", "weights_tie"),
    ("prune keeps equal times", 0x44D79F8, "77", "73", "prune_deposits_10_20_31"),
)


def check_vote_limit(image, relative):
    """With the limit 0x897 patched to 3, a voter's fifth open vote is dropped and others still vote."""
    at = 0x368CC5E
    if image.blob[image.offset(at):image.offset(at) + 4] != struct.pack("<I", 0x897):
        raise V.Failure("vote limit immediate moved")
    bridge = Bridge(image, relative, EVEN, {at: 3, at + 1: 0})
    for nonce in range(1, 7):
        bridge.step(*opened(nonce=nonce))
    counts = []
    for voter in (1, 2):
        for nonce in range(1, 7):
            if bridge.step(*final(voter, nonce=nonce)) != "ok":
                raise V.Failure("a dropped vote is not reported")
            counts.append(bridge.state()[1].count("112:"))
    if counts != [1, 2, 3, 4, 4, 4, 4, 4, 4, 4, 4, 4]:
        raise V.Failure("vote limit: %s" % counts)
    if bridge.step(*final(3, nonce=1)) != "decided:112" or bridge.state()[1].count("112:") != 3:
        raise V.Failure("vote limit: decision")
    bridge.step(*final(1, nonce=6))
    if not bridge.state()[1].endswith("66.6=112:1"):
        raise V.Failure("vote limit: a decision frees a vote")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = load_image()
    relative = image.relative()
    table = rows(image, relative)
    text = "\n".join(table) + "\n"
    if args.write:
        ORACLE.write_text(text)
    elif ORACLE.read_text() != text:
        raise SystemExit("oracle.tsv differs from the interpreted target bytes")
    check_vote_limit(image, relative)
    for name, at, old, new, scenario in CONTROLS:
        old, new = bytes.fromhex(old), bytes.fromhex(new)
        offset = image.offset(at)
        if image.blob[offset:offset + len(old)] != old:
            raise V.Failure("%s: bytes at %#x are %s" % (name, at, image.blob[offset:offset + len(old)].hex()))
        patched = rows(image, relative, {at + i: byte for i, byte in enumerate(new)}, scenario)
        if patched[1:] == [row for row in table[1:] if row.split("\t")[0] == scenario]:
            raise V.Failure("patch had no effect: " + name)
    print("%d scenarios, %d steps; vote limit checked; %d/%d byte patches change the result" % (
        len({row.split("\t")[0] for row in table[1:]}), len(table) - 1, len(CONTROLS), len(CONTROLS)))


if __name__ == "__main__":
    main()

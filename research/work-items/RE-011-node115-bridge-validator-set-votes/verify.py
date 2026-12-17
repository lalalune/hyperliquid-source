#!/usr/bin/env python3
"""RE-011 #3929: interpreted replay of how node #115 moves the bridge to another validator set.

Static only. The pinned ELF is read and interpreted by tools/x86_115.py; it is never executed. Each scenario starts
from an empty Bridge2 image and a validator history of several epochs, and sends steps through the target bytes of

    0x3688f90  open the signature round of an epoch
    0x44d69f0  sign the validator set of an epoch
    0x44d7f10  vote that Ethereum finalized the set of an epoch, which selects that epoch

with all callees, except the stubs of RE-011-node115-bridge-withdrawal-votes: allocation, libc memory functions, the
error log, the request hash, the Agent digest, and the ECDSA recovery. The state is read back from the native maps.

Without --write the derived table must equal oracle.tsv, which src/bridge/tests/validator_set_votes_emulated.rs
replays on the Rust model. The request hash is stubbed there, but the stub checks its argument. requests.tsv holds the
hash of such arguments, for which 0x4526230 runs with its ABI encoder and Keccak and without that stub.

    python3 research/work-items/RE-011-node115-bridge-validator-set-votes/verify.py [--write]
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
    "withdrawal_votes", HERE.parent / "RE-011-node115-bridge-withdrawal-votes/verify.py")
W = importlib.util.module_from_spec(spec)
spec.loader.exec_module(W)
V = W.V

from x86_115 import HEAP_BASE, R8, R9, RCX, RDI, RDX, RSI, load_image  # noqa: E402

ORACLE, REQUESTS = HERE / "oracle.tsv", HERE / "requests.tsv"
INNER_HASH = 0x4526230
ROUND, SIGN, FINALIZE = 0x3688F90, 0x44D69F0, 0x44D7F10
BRIDGE, HISTORY, ACTION, OUT, EPOCHS = V.BRIDGE, V.HISTORY, V.ACTION, V.OUT, V.EPOCHS
SET = HEAP_BASE + 0x9000                                 # one leaf of a BTreeSet of 48-byte rows
LIMIT = V.LIMIT


class Bridge(W.Bridge):
    """`history` maps an epoch to rows of (stake, signer, other address). The key of a row is its position."""

    def __init__(self, image, relative, history, selected, patches=None):
        super().__init__(image, relative, [(1, 1)], patches)
        mem = self.mem
        self.m.calls[W.REQUEST_HASH] = self.m.slots[W.REQUEST_HASH] = self.set_hash
        for ring in (0x108, 0x140):
            mem.write(BRIDGE + ring + 8, 8, 0x10)
        rows, stakes = V.ROWS, V.STAKES
        for index, (epoch, members) in enumerate(sorted(history.items())):
            mem.put_bytes(EPOCHS + 0x38 * index, struct.pack("<QQQQQ", epoch, max(len(members), 1), rows, 0,
                                                             len(members)) + bytes(0x10))
            for position, (stake, signer, other) in enumerate(members):
                mem.put_bytes(stakes, V.address(0x70) + bytes(4) + struct.pack("<Q", stake))
                mem.put_bytes(rows, V.key(position + 1) + struct.pack("<QQQQ", 1, stakes, 0, 1)
                              + V.address(signer) + V.address(other))
                rows, stakes = rows + 0x68, stakes + 0x20
        mem.put_bytes(HISTORY, struct.pack("<QQQQ", len(history), EPOCHS, 0, len(history)))
        mem.write(HISTORY + 0x58, 8, selected)

    def memcpy(self, m):
        if m.regs[RDX]:                                  # an empty ring is copied from a dangling pointer
            super().memcpy(m)

    def set_hash(self, m):
        record, (epoch, members) = self.mem.bytes_at(m.regs[RSI], 0x28), self.request
        root, _, length, word = struct.unpack("<QQQQ", record[8:40])
        if (record[0], length, word, m.regs[RDX]) != (4, len(members), epoch, W.CHAIN):
            raise V.Failure("signed request differs from the action")
        if members and self.mem.bytes_at(root, 48 * len(members)) != self.leaf(members):
            raise V.Failure("signed members differ from the action")
        self.mem.put_bytes(m.regs[RDI], bytes(0x40))

    @staticmethod
    def leaf(members):
        return b"".join(struct.pack("<Q", stake) + V.address(signer) + V.address(other)
                        for stake, signer, other in members)

    def step(self, kind, *args):
        mem, run = self.mem, self.m.run
        mem.put_bytes(OUT, bytes(0x70))
        if kind == "round":
            run(ROUND, {RDI: OUT, RSI: BRIDGE + 0xF0, RDX: args[0]})
            return self.result()
        voter, epoch, members, *rest = args
        members = sorted(members)
        mem.put_bytes(V.SIGNER, V.address(voter))
        mem.put_bytes(SET, bytes(0x300))
        mem.put_bytes(SET, self.leaf(members))
        mem.write(SET + 0x21A, 2, len(members))
        mem.put_bytes(ACTION, struct.pack("<QQQQ", SET if members else 0, 0, len(members), epoch))
        if kind == "sign":
            byte, self.recovered = rest
            self.request, self.signature, self.recoveries = (epoch, members), bytes([byte]) * 65, 0
            mem.put_bytes(ACTION + 0x20, self.signature + bytes(7))
            run(SIGN, {RDI: OUT, RSI: BRIDGE, RDX: W.CHAIN, RCX: V.SIGNER, R8: ACTION, R9: HISTORY})
            return "%s/%d" % (self.result(), self.recoveries)
        run(FINALIZE, {RDI: OUT, RSI: BRIDGE, RDX: ACTION, RCX: V.SIGNER, R8: HISTORY})
        return self.result()

    def state(self):
        """Selected epoch, then per epoch whether it is decided and who signed or voted."""
        mem = self.mem

        def entries(at, size, text):
            rows = []
            for row in self.row_rings(BRIDGE + at, 0x30):
                values = self.row_rings(row + 8, 0x40)
                if len(values) > 1 or any(self.ring(value + 0x20, 72) for value in values):
                    raise V.Failure("more than one value in a tracker entry")
                voters = [text(item) for value in values for item in self.ring(value, size)]
                rows.append("%d[%s]%s" % (mem.read(row, 8), ("decided", "open")[mem.read(row + 0x28, 1)],
                                          "+".join(voters)))
            return " ".join(rows) or "-"

        def signature(item):
            byte, = set(item[32:97])
            return "%d#%d" % (item[0] - 0x80, byte)

        return (str(mem.read(HISTORY + 0x58, 8)), entries(0x108, 0x68, signature),
                entries(0x140, 32, lambda item: str(item[0] - 0x80)))


A = ((100, 1, 11), (100, 2, 12), (100, 3, 13))
B = ((50, 1, 11), (150, 2, 12), (100, 4, 14))
C = ((1, 5, 15), (1, 6, 16), (1, 7, 17))


def sign(voter, epoch, members, byte=None, recovered=None):
    return "sign", voter, epoch, members, byte or 0x50 + voter, voter if recovered is None else recovered


def final(voter, epoch, members):
    return "final", voter, epoch, members


def changed(members, row, field, value):
    rows = [list(member) for member in members]
    rows[row][field] = value
    return tuple(map(tuple, rows))


def scenarios():
    """Yield (name, history, selected epoch, steps)."""
    plain = {7: A, 8: B, 9: C}
    yield "sign", plain, 7, [("round", 8), ("round", 8)] + [sign(v, 8, B) for v in (1, 2, 1, 3)] + [
        sign(1, 8, B, byte=9), ("round", 8)]
    yield "sign_without_round", plain, 7, [sign(v, 8, B) for v in (1, 2, 3)]
    yield "sign_selected_and_older", {5: C, 7: A}, 7, [sign(1, 7, A), sign(1, 5, C), sign(2, 5, C), sign(3, 5, C)]
    yield "finalize", plain, 7, [sign(1, 8, B), sign(1, 9, C), sign(2, 7, A)] + [
        final(v, 8, B) for v in (1, 1, 2, 3, 3)] + [final(4, 8, B), final(1, 7, A), sign(3, 9, C), sign(4, 9, C)]
    yield "finalize_skips_an_epoch", plain, 7, [("round", 8), ("round", 9), sign(1, 8, B), final(1, 8, B)] + [
        final(v, 9, C) for v in (1, 2, 3)] + [final(1, 8, B), final(5, 8, B), final(5, 9, C)]
    yield "votes_survive_a_change", plain, 7, [final(1, 9, C), final(2, 9, C)] + [
        final(v, 8, B) for v in (1, 2, 3)] + [final(1, 9, C), final(4, 9, C)]
    # With the stakes of epoch 8 the votes for epoch 9 are enough before the next one.
    yield "quorum_by_a_change", {7: A, 8: changed(B, 0, 0, 900), 9: C}, 7, [final(1, 9, C)] + [
        final(v, 8, changed(B, 0, 0, 900)) for v in (1, 2, 3)] + [final(1, 9, C), final(2, 9, C), final(4, 9, C)]
    yield "current_and_older", plain, 8, [final(1, 8, B), final(1, 7, A), final(1, 7, B), final(9, 8, B)]
    yield "strangers", plain, 7, [step(9, 8, B) for step in (sign, final)] + [
        sign(9, 8, changed(B, 0, 0, LIMIT)), final(9, 8, changed(B, 0, 0, LIMIT))]
    yield "no_selected_epoch", plain, 6, [sign(1, 8, B), final(1, 8, B), final(1, 6, A)]
    yield "no_proposed_epoch", plain, 7, [sign(1, 10, B), final(1, 10, B), sign(1, 10, B, recovered=2),
                                         sign(1, 6, B), final(1, 6, B)]
    yield "recovery", plain, 7, [sign(1, 8, B, recovered=0), sign(1, 8, B, recovered=2), sign(1, 8, A, recovered=2),
                                 sign(1, 8, A), sign(9, 8, B, recovered=0)]
    for name, members in (
            ("stake", changed(B, 2, 0, 101)), ("signer", changed(B, 2, 1, 5)), ("other", changed(B, 2, 2, 15)),
            ("missing", B[:2]), ("extra", B + ((1, 9, 9),)), ("empty", ()), ("epoch_of_another", C)):
        yield "members_" + name, plain, 7, [step(1, 8, members) for step in (sign, final)]
    for value in (LIMIT - 1, LIMIT, (1 << 64) - 1):
        members = changed(B, 1, 0, value)
        yield "stake_%d" % value, {7: A, 8: members}, 7, [
            step(1, 8, members) for step in (sign, final)] + [sign(1, 8, members, recovered=0)]
        yield "epoch_%d" % value, {7: A, value: B}, 7, [step(1, value, B) for step in (sign, final)]
        yield "stake_and_epoch_%d" % value, {7: A}, 7, [step(1, LIMIT + 5, members) for step in (sign, final)]
    yield "empty_sets", {7: A, 8: ()}, 7, [step(v, 8, ()) for v in (1, 2, 3) for step in (sign, final)] + [
        final(1, 8, ())]
    tie = ((66, 1, 11), (33, 2, 12), (0, 3, 13))
    yield "weights_tie", {7: tie, 8: B}, 7, [step(v, 8, B) for v in (1, 3, 2) for step in (sign, final)]
    yield "weight_overflow", {7: (((1 << 64) - 1, 1, 11), (1, 2, 12)), 8: B}, 7, [
        step(v, 8, B) for v in (1, 2) for step in (sign, final)]
    yield "shared_signer", {7: ((10, 1, 11), (90, 1, 12), (5, 2, 13)), 8: B}, 7, [sign(1, 8, B), final(1, 8, B)]
    # Validator 1 has another signer in epoch 8, and its vote for epoch 9 still counts there.
    moved = ((100, 4, 11), (100, 2, 12), (100, 3, 13))
    yield "signer_changes", {7: A, 8: moved, 9: C}, 7, [final(1, 9, C), sign(1, 9, C)] + [
        final(v, 8, moved) for v in (1, 2, 3)] + [final(1, 9, C), final(4, 9, C), sign(4, 9, C), final(2, 9, C),
                                                  final(3, 9, C)]
    state = 0x46
    for index in range(30):
        members = (A, B, C, moved)
        history = {epoch: members[(epoch + index) % 4] for epoch in range(3, 8)}
        steps = []
        for _ in range(40):
            picks = []
            for _ in range(5):
                state = (state * 6364136223846793005 + 1442695040888963407) % (1 << 64)
                picks.append(state >> 40)
            epoch, voter = picks[1] % 6 + 2, picks[2] % 7 + 1
            proposed = history.get(epoch, A) if picks[3] % 9 else members[picks[3] // 9 % 4]
            if picks[0] % 10 == 0:
                steps.append(("round", epoch))
            elif picks[0] % 10 < 4:
                steps.append(sign(voter, epoch, proposed, byte=picks[4] % 250 + 1,
                                  recovered=None if picks[4] // 250 % 12 else voter % 3))
            else:
                steps.append(final(voter, epoch, proposed))
        yield "mixed_%02d" % index, history, 3, steps


COLUMNS = ("scenario", "history", "selected", "step", "result", "selected_after", "signatures", "votes")


def member_text(members):
    return ",".join("%d:%d:%d" % member for member in sorted(members)) or "-"


def rows(image, relative, patches=None, only=None):
    out = ["\t".join(COLUMNS)]
    for name, history, selected, steps in scenarios():
        if only and name != only:
            continue
        # The order of the rows is the order of the keys.
        told = " ".join("%d=%s" % (epoch, ",".join("%d:%d:%d" % row for row in members) or "-")
                        for epoch, members in sorted(history.items()))
        bridge = Bridge(image, relative, history, selected, patches)
        for step in steps:
            before = bridge.state()
            result = bridge.step(*step)
            after = bridge.state()
            if result.startswith("0x") and after != before:
                raise V.Failure("%s: a refused step changed the state" % name)
            shown = " ".join(member_text(part) if isinstance(part, tuple) else str(part) for part in step)
            out.append("\t".join((name, told, str(selected), shown, result) + after))
    return out


# (name, address, original bytes, patched bytes, scenario): each patch must change the table.
CONTROLS = (
    ("stake limit jae to ja", 0x364CCD2, "0f83", "0f87", "stake_%d" % LIMIT),
    ("epoch limit jae to ja", 0x364CEA0, "73", "77", "epoch_%d" % LIMIT),
    ("sign mismatch ignored", 0x44D6F17, "0f8480010000", "0f1f44000090", "members_stake"),
    ("sign signer ignored", 0x44D6E8B, "74", "eb", "recovery"),
    ("final mismatch ignored", 0x44D806E, "0f8448020000", "0f1f44000090", "members_stake"),
    ("current epoch votes", 0x44D807F, "0f86a0000000", "0f1f44000090", "current_and_older"),
    ("epoch not selected", 0x44D80DA, "4d896f58", "0f1f4000", "finalize"),
    ("quorum tie", 0x422E25F, "92", "96", "weights_tie"),
)


def requests(image, relative):
    """Members, epoch, and the hash that 0x4526230 gives for `updateValidatorSet`."""
    out = ["members\tepoch\thash"]
    bridge = Bridge(image, relative, {7: A}, 7)
    many = tuple((1000 - index, index + 1, 200 - index) for index in range(11))
    for members, epoch in ((A, 7), (B, 8), (C, 9), ((), 8), (many, (1 << 64) - 1),
                           (((5, 2, 1), (5, 1, 2), (5, 1, 1), (4, 9, 9)), 256)):
        members, record = sorted(members), ACTION + 0x80
        bridge.mem.put_bytes(SET, bytes(0x300))
        bridge.mem.put_bytes(SET, bridge.leaf(members))
        bridge.mem.write(SET + 0x21A, 2, len(members))
        bridge.mem.put_bytes(record, struct.pack("<QQQQQ", 4, SET if members else 0, 0, len(members), epoch))
        bridge.m.run(INNER_HASH, {RDI: OUT, RSI: record})
        out.append("%s\t%d\t%s" % (member_text(members), epoch, bridge.mem.bytes_at(OUT, 32).hex()))
    return out


def check_vote_limit(image, relative):
    """With the limit 0x897 patched to 3 a fifth open vote is dropped, unless the epoch is known.

    A decided epoch does not count, so the decision on epoch 8 allows one more.
    """
    for make, at, column in ((sign, 0x368E926, 1), (final, 0x368C025, 2)):
        if image.blob[image.offset(at):image.offset(at) + 4] != struct.pack("<I", 0x897):
            raise V.Failure("vote limit immediate moved")
        bridge = Bridge(image, relative, {7: A, **{epoch: B for epoch in range(8, 16)}}, 7, {at: 3, at + 1: 0})

        def open_votes(voter, epoch):
            if not bridge.step(*make(voter, epoch, B)).startswith("ok"):
                raise V.Failure("a dropped vote is not reported")
            return [int(row.split("[")[0]) for row in bridge.state()[column].split()]

        counts = [len(open_votes(1, epoch)) for epoch in (8, 9, 10, 11, 12, 13, 8)]
        if counts != [1, 2, 3, 4, 4, 4, 4]:
            raise V.Failure("vote limit: %s" % counts)
        open_votes(2, 8), open_votes(3, 8)
        if "8[decided]" not in bridge.state()[column]:
            raise V.Failure("vote limit: no decision")
        if open_votes(1, 12) != [8, 9, 10, 11, 12] or open_votes(1, 13) != [8, 9, 10, 11, 12]:
            raise V.Failure("vote limit: a decision frees one vote")
        open_votes(2, 13), open_votes(1, 13)
        if not bridge.state()[column].split()[-1].startswith("13[open]1"):
            raise V.Failure("vote limit: a known epoch")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = load_image()
    relative = image.relative()
    table = rows(image, relative)
    for path, lines in ((ORACLE, table), (REQUESTS, requests(image, relative))):
        text = "\n".join(lines) + "\n"
        if args.write:
            path.write_text(text)
        elif path.read_text() != text:
            raise SystemExit("%s differs from the interpreted target bytes" % path.name)
    check_vote_limit(image, relative)
    for name, at, old, new, scenario in CONTROLS:
        old, new = bytes.fromhex(old), bytes.fromhex(new)
        offset = image.offset(at)
        if image.blob[offset:offset + len(old)] != old:
            raise V.Failure("%s: bytes at %#x are %s" % (name, at, image.blob[offset:offset + len(old)].hex()))
        patched = rows(image, relative, {at + i: byte for i, byte in enumerate(new)}, scenario)
        if patched[1:] == [row for row in table[1:] if row.split("\t")[0] == scenario]:
            raise V.Failure("patch had no effect: " + name)
    print("%d scenarios, %d steps; vote limits checked; %d/%d byte patches change the result" % (
        len({row.split("\t")[0] for row in table[1:]}), len(table) - 1, len(CONTROLS), len(CONTROLS)))


if __name__ == "__main__":
    main()

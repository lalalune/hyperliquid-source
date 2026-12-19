#!/usr/bin/env python3
"""RE-011 #3917: one interpreted #115 Bridge2 state through deposits, withdrawals and an epoch change.

Static only. The pinned ELF is read and interpreted by tools/x86_115.py; it is never executed. Each scenario starts
from one empty Bridge2 image and one validator history, and every step of the scenario runs on that same image
through the target bytes of

    0x36ca5b0 + 0x44d6400 + 0x44d6680   deposit vote of a validator, finished deposit and credit
    0x44d83f0                           open a withdrawal (what withdraw3 does on the bridge)
    0x44d7210                           sign a withdrawal
    0x44d7b10                           vote that Ethereum finalized a withdrawal
    0x3688f90                           open the signature round of an epoch (what a begin block that publishes
                                        a snapshot does, RE-011-i3917-bridge-begin-block-round)
    0x44d69f0                           sign the validator set of an epoch
    0x44d7f10                           vote that Ethereum finalized the set of an epoch; its quorum selects the
                                        epoch at history +0x58, which every later step reads
    0x44d7860                           prune old finished deposits and withdrawals

with all callees, except the stubs of the three vote packets this reuses (allocation, libc memory functions, the
error log, the request hashes 0x4526e40, the Agent digest 0x46e1cb0 and the ECDSA recovery 0x1536a90). The state is
read back from the native maps after every step.

Without --write the derived table must equal oracle.tsv, which src/bridge/tests/joint_sequence_emulated.rs replays
on the Rust model, step by step and state by state.

    python3 research/work-items/RE-011-i3917-bridge-joint-sequence/verify.py [--write]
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
    "validator_set_votes", HERE.parent / "RE-011-node115-bridge-validator-set-votes/verify.py")
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)
W, V = S.W, S.V

from x86_115 import RSI, load_image  # noqa: E402

ORACLE = HERE / "oracle.tsv"
A, B, C = S.A, S.B, S.C            # (stake, signer, cold) rows of epochs 7, 8 and 9
U, D, E = 0x42, 0x11, 0x12         # withdrawing user and two destinations
T1, T2, T3 = (10, 20, 30), (10, 20, 31), (11, 0, 0)
FULL = 6_000_000


class Joint(S.Bridge):
    def __init__(self, image, relative, history, selected, patches=None):
        super().__init__(image, relative, history, selected, patches)
        self.m.calls[W.REQUEST_HASH] = self.m.slots[W.REQUEST_HASH] = self.any_hash

    def any_hash(self, m):
        """0x4526e40 is called for both request tags: 5 by 0x44d7210 and 4 by 0x44d69f0."""
        tag = self.mem.read(m.regs[RSI], 1)
        if tag == 5:
            return W.Bridge.request_hash(self, m)
        if tag == 4:
            return self.set_hash(m)
        raise V.Failure("request tag %d" % tag)

    def run(self, step):
        kind, args = step[0], step[1:]
        if kind == "deposit":
            voter, block, log_index, usd, time = args
            result, decided, credited = self.vote("V", voter, (block, 5, log_index, 0x44, 0), usd, U, time)
            return result if decided == "-" else "%s:%s:%s" % (result, decided, credited)
        if kind in ("open", "prune"):
            return W.Bridge.step(self, kind, *args)
        if kind in ("wsign", "wfinal"):
            return W.Bridge.step(self, kind[1:], *args)
        if kind == "round":
            return S.Bridge.step(self, "round", *args)
        if kind in ("vsign", "vfinal"):
            return S.Bridge.step(self, {"vsign": "sign", "vfinal": "final"}[kind], *args)
        raise V.Failure(kind)

    def joint_state(self):
        balance, votes, finished_deposits, _events = V.Bridge.state(self)
        pending, final_votes, finished, _deposits, pruned, _balance = W.Bridge.state(self)
        selected, signatures, set_votes = S.Bridge.state(self)
        return (balance, votes, finished_deposits, pending, final_votes, finished, pruned, selected, signatures,
                set_votes)


def deposit(voter, block=100, log_index=0, usd=FULL, time=T1):
    return "deposit", voter, block, log_index, usd, time


def opened(user=U, dest=D, usd=900, nonce=7):
    return "open", user, dest, usd, nonce


def wsign(voter, user=U, dest=D, usd=900, nonce=7, byte=None, recovered=None):
    return ("wsign", voter, user, dest, usd, nonce, byte or 0x50 + voter, voter if recovered is None else recovered)


def wfinal(voter, user=U, dest=D, usd=900, nonce=7, value=0x70, time=T1):
    return "wfinal", voter, user, dest, usd, nonce, value, time


def vsign(voter, epoch, members, byte=None, recovered=None):
    return ("vsign",) + S.sign(voter, epoch, members, byte, recovered)[1:]


def vfinal(voter, epoch, members):
    return "vfinal", voter, epoch, members


def scenarios():
    """Yield (name, history, selected epoch, steps)."""
    plain = {7: A, 8: B, 9: C}
    yield "deposit_withdraw_across_an_epoch_change", plain, 7, (
        [deposit(v) for v in (1, 2, 4, 3, 1)]
        + [opened(), wsign(1, recovered=2)] + [wsign(v) for v in (1, 2)]
        + [("round", 8)] + [vsign(v, 8, B) for v in (1, 2, 3)] + [vfinal(v, 8, B) for v in (1, 2, 3)]
        # Epoch 8: signer 3 has left, signer 4 holds key 3; keys 1 and 2 now weigh 50 and 150.
        + [wsign(3), wsign(4), wsign(1, byte=9)]
        + [wfinal(v) for v in (3, 1, 2, 4)]
        + [deposit(v, log_index=1, time=T2) for v in (3, 1, 2, 4)]
        + [("round", 8), ("round", 9), ("prune", T1), deposit(1), ("prune", T2), wfinal(1, time=T3)])
    # Votes cast under one epoch keep their keys; the quorum is counted with the stakes of the selected epoch.
    yield "open_votes_meet_new_stakes", plain, 7, (
        [opened(), wsign(1), wfinal(1), deposit(1), deposit(2)]
        + [vfinal(v, 8, B) for v in (1, 2, 3)]
        + [wsign(2), wfinal(2), deposit(4), deposit(1, log_index=1)]
        + [vsign(4, 9, C), vfinal(4, 9, C), vfinal(2, 9, C), wsign(4), wfinal(4), deposit(2, log_index=1)])
    yield "change_while_signing_a_set", plain, 7, (
        [("round", 9), vsign(1, 9, C), vsign(2, 9, C), vfinal(1, 8, B), vfinal(2, 8, B), vfinal(3, 8, B),
         vsign(4, 9, C), vsign(3, 9, C), vfinal(4, 9, C), vfinal(2, 9, C), vfinal(1, 9, C)]
        # Epoch 9 has signers 5, 6 and 7 only.
        + [opened(nonce=1), wsign(1, nonce=1), wsign(5, nonce=1), wsign(6, nonce=1), wfinal(5, nonce=1),
           wfinal(6, nonce=1), wfinal(7, nonce=1), deposit(5), deposit(6), deposit(7), ("prune", T1)])
    state = 0x3917
    members = (A, B, C)
    for index in range(24):
        history = {7: A, 8: B, 9: C, 10: members[index % 3]}
        steps, open_rows = [], set()
        for _ in range(48):
            picks = []
            for _ in range(6):
                state = (state * 6364136223846793005 + 1442695040888963407) % (1 << 64)
                picks.append(state >> 40)
            kind, voter = picks[0] % 16, picks[1] % 7 + 1
            nonce = picks[2] % 2 + 1
            time = ((10, 11)[picks[3] % 2], picks[3] // 2 % 2 * 20, picks[3] // 4 % 2)
            epoch = (8, 8, 9, 10)[picks[4] % 4]
            trio = (voter, voter % 7 + 1, (voter + 1) % 7 + 1)
            if kind < 3:
                steps.extend(deposit(v, block=100 + picks[2] % 3, log_index=picks[2] // 3 % 2, time=time,
                                     usd=(FULL, FULL, 4_999_999)[picks[5] % 3]) for v in trio[:picks[5] % 3 + 1])
            elif kind < 5:
                if nonce not in open_rows:
                    open_rows.add(nonce)
                    steps.append(opened(nonce=nonce))
            elif kind < 8:
                steps.append(wsign(voter, nonce=nonce, byte=picks[5] % 250 + 1,
                                   recovered=None if picks[5] % 11 else voter % 3))
            elif kind < 10:
                steps.extend(wfinal(v, nonce=nonce, value=0x70 + (picks[5] % 5 == 0), time=time)
                             for v in trio[:picks[5] % 3 + 1])
            elif kind < 11:
                steps.append(("round", epoch))
            elif kind < 13:
                steps.append(vsign(voter, epoch, history[epoch], byte=picks[5] % 250 + 1))
            elif kind < 15:
                # Three reports in a row, so that a quorum and an epoch change happen often.
                steps.extend(vfinal(v, epoch, history[epoch]) for v in trio)
            else:
                steps.append(("prune", time))
        yield "mixed_%02d" % index, history, 7, steps


COLUMNS = ("scenario", "history", "selected", "step", "result", "balance", "deposit_votes", "finished_deposits",
           "withdrawals", "withdrawal_votes", "finished_withdrawals", "pruned", "selected_after", "set_signatures",
           "set_votes")


def shown(value):
    if isinstance(value, tuple) and value and isinstance(value[0], tuple):
        return S.member_text(value)
    if isinstance(value, tuple):
        return "/".join(map(str, value))
    return str(value)


def rows(image, relative, patches=None, only=None):
    out = ["\t".join(COLUMNS)]
    for name, history, selected, steps in scenarios():
        if only and name != only:
            continue
        told = " ".join("%d=%s" % (epoch, ",".join("%d:%d:%d" % row for row in members) or "-")
                        for epoch, members in sorted(history.items()))
        bridge = Joint(image, relative, history, selected, patches)
        open_rows = set()
        for step in steps:
            if step[0] == "open":                        # withdraw3 never opens a request twice
                if (step[1], step[4]) in open_rows:
                    continue
                open_rows.add((step[1], step[4]))
            before = bridge.joint_state()
            result = bridge.run(step)
            after = bridge.joint_state()
            if result.startswith("decided"):
                open_rows.discard((step[2], step[5]))
            if result.startswith("0x") and after != before:
                raise V.Failure("%s: a refused step changed the state" % name)
            out.append("\t".join((name, told, str(selected), " ".join(map(shown, step)), result) + after))
    return out


# (name, address, original bytes, patched bytes, scenario): each patch must change the joint table.
CONTROLS = (
    ("epoch not selected", 0x44D80DA, "4d896f58", "0f1f4000", "deposit_withdraw_across_an_epoch_change"),
    ("withdrawal signer ignored", 0x44D7480, "74", "eb", "deposit_withdraw_across_an_epoch_change"),
    ("deposit signer miss word", 0x36CA928, "2b", "2c", "deposit_withdraw_across_an_epoch_change"),
    ("quorum tie", 0x422E25F, "92", "96", "open_votes_meet_new_stakes"),
    ("prune keeps equal times", 0x44D79F8, "77", "73", "deposit_withdraw_across_an_epoch_change"),
)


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
    kinds = {}
    for row in table[1:]:
        kind = row.split("\t")[3].split(" ")[0]
        kinds[kind] = kinds.get(kind, 0) + 1
    changes, previous = 0, None
    for row in table[1:]:
        cells = row.split("\t")
        if previous is not None and previous[0] == cells[0] and previous[12] != cells[12]:
            changes += 1
        previous = cells
    print("%d scenarios, %d steps: %s" % (len({row.split("\t")[0] for row in table[1:]}), len(table) - 1,
                                          " ".join("%s=%d" % item for item in sorted(kinds.items()))))
    print("epoch changes (selected epoch moved by a step): %d" % changes)
    for name, at, old, new, scenario in CONTROLS:
        old, new = bytes.fromhex(old), bytes.fromhex(new)
        offset = image.offset(at)
        if image.blob[offset:offset + len(old)] != old:
            raise V.Failure("%s: bytes at %#x are %s" % (name, at, image.blob[offset:offset + len(old)].hex()))
        patched = rows(image, relative, {at + i: byte for i, byte in enumerate(new)}, scenario)
        if patched[1:] == [row for row in table[1:] if row.split("\t")[0] == scenario]:
            raise V.Failure("patch had no effect: " + name)
        print("control %s changes %s" % (name, scenario))
    print("%d/%d byte patches change the result" % (len(CONTROLS), len(CONTROLS)))


if __name__ == "__main__":
    main()

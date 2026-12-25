#!/usr/bin/env python3
"""RE-010 #3924, node #115: arm E of the vote apply step, interpreted from 0x2913750 (copies 0x50d3f40, 0x50d3530).

E goes on to 0x2c51ab0 (copies 0x55c1110, 0x55c1580), which checks both stakers with 0x2c57e90 (0x55cdd30, 0x55cd8a0)
and writes the Aqav2 token row at exchange +0x398. Two calls are answered by the scenario and recorded: the total stake
check 0x2c59480 (0x55cf5d0, 0x55cfa30) and the EVM account read behind slot 0x64e6ff8 (0x434d930). The table is
aqav2.tsv; `--write` rewrites it. The node is not executed.
"""
import argparse
import importlib.util
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("vote_apply", HERE / "verify.py")
V = importlib.util.module_from_spec(spec)
spec.loader.exec_module(V)
Halt, Machine, T, user, tag = V.Halt, V.Machine, V.T, V.user, V.tag
from x86_115 import RAX, RCX, RDI, RDX, RSI  # noqa: E402  (path set by verify.py)

TABLE = HERE / "aqav2.tsv"
MUTANTS = HERE / "aqav2-mutants.tsv"
# label, handler, staker check, total stake check, shift of the fields above +0x3e8
ARMS = {"central": (0x2C51AB0, 0x2C57E90, 0x2C59480, 0), "timed": (0x55C1110, 0x55CDD30, 0x55CF5D0, 0),
        "recording": (0x55C1580, 0x55CD8A0, 0x55CFA30, 0xB70)}
SIZES = (1132, 1158)
ACCOUNT_SLOT, ACCOUNT = 0x64E6FF8, 0x434D930
EMPTY_CODE = bytes.fromhex("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
REAL = V.REAL | frozenset((
    0x22BEA80, 0x243EEA0, 0x2444C50, 0x24C53B0, 0x2B6E200, 0x2C51AB0, 0x2C57E90, 0x2DBC240, 0x2424C30, 0x2425490,
    0x24255D0, 0x1D13340, 0x1D4C230, 0x1D5E4A0, 0x243C6D0, 0x24BA700, 0x24C9760, 0x24DA0B0,
    0x4CFE1A0, 0x4D1BA20, 0x4D2FE70, 0x4DA8390, 0x4DA8DA0, 0x4DA8E10, 0x4DC31D0, 0x4EF42F0, 0x51D1500, 0x51D87E0,
    0x51E1590, 0x5347DE0, 0x55C1110, 0x55C1580, 0x55CD8A0, 0x55CDD30, 0x57EC4D0, 0x57F7950, 0x57F8390, 0x5812310,
    0x5B89610))
TECH, TREAS, TEA, ERC, CONTRACT, OTHER = 0x11, 0x22, 0x44, 0x55, 0x66, 0x77
ROLES = ((TECH, 0, 0), (TREAS, 0, 1))
KEPT = bytes(range(0xA0, 0xE8))
NEW = struct.pack("<9Q", 0, 8, 0, 0, 0, 8, 0, 0, 0)
SCENARIOS = []


def row(token, tech=TECH, treas=TREAS, tea=TEA, erc=ERC):
    return (token, tech, treas, tea, erc)


def scenario(name, token=0, vote=(TECH, TREAS, TEA, ERC), tokens=1, contract=CONTRACT, roles=ROLES, rows=(), form="rows",
             stake=(None, None), code=None, users=()):
    SCENARIOS.append(dict(name=name, token=token, vote=vote, tokens=tokens, contract=contract, roles=roles, rows=rows,
                          form=form, stake=stake, code=code, users=users))


for token, tokens in ((0, 0), (1, 1), (5, 1), (2**63, 3), (1, 3), (2, 3), (0, 3)):
    scenario("token_%d_of_%d" % (token, tokens), token, tokens=tokens)
scenario("new")
scenario("same_staker", vote=(TECH, TECH, TEA, ERC))
scenario("same_staker_without_role", vote=(OTHER, OTHER, TEA, ERC))
for who, i in (("technical", 0), ("treasury", 1)):
    base = list(ROLES)
    for label, entry in (("no_role", None), ("role_0", 0), ("role_1", 1), ("role_token_1", "token")):
        roles = list(base)
        if entry is None:
            del roles[i]
        elif entry == "token":
            roles[i] = (roles[i][0], 1, roles[i][2])
        else:
            roles[i] = (roles[i][0], 0, entry)
        scenario("%s_%s" % (who, label), roles=roles)
    stake = [None, None]
    stake[i] = 0x9C
    scenario("%s_stake_error" % who, stake=tuple(stake))
scenario("both_stake_errors", stake=(0x9C, 0xF1))
scenario("no_roles", roles=())
scenario("more_roles", roles=((0x05, 0, 1), (TECH, 0, 0), (0x18, 0, 0), (TREAS, 0, 1), (0x90, 0, 0)))
scenario("no_contract", contract=None)
scenario("rebalance_is_contract", vote=(TECH, TREAS, TEA, CONTRACT))
scenario("treasury_evm_is_contract", vote=(TECH, TREAS, CONTRACT, ERC))
scenario("code_empty_hash", code="empty")
scenario("code_other_hash", code="other")
scenario("code_zero_hash", code="zero")
scenario("treasury_evm_is_user", users=(TEA,))
scenario("other_user", users=(OTHER,))
scenario("staker_is_user", users=(TECH,))
# A staker in the row of another token is refused. The row of token 0 itself does not count and takes new stakers.
for form in ("rows", "rows_wrapped"):
    scenario("held_both_%s" % form, rows=(row(0),), form=form)
    scenario("held_technical_%s" % form, rows=(row(0, treas=OTHER),), form=form)
    scenario("held_treasury_%s" % form, rows=(row(0, tech=OTHER),), form=form)
    scenario("held_crossed_%s" % form, rows=(row(0, tech=TREAS, treas=TECH),), form=form)
    scenario("held_in_other_token_%s" % form, rows=(row(0, 0x31, 0x32), row(7, tech=0x33)), form=form)
    scenario("treasury_in_other_token_%s" % form, rows=(row(7, 0x33, TREAS),), form=form)
    scenario("technical_as_other_treasury_%s" % form, rows=(row(7, 0x33, TECH),), form=form)
    scenario("held_and_in_other_token_%s" % form, rows=(row(0), row(7)), form=form)
    scenario("replace_%s" % form, rows=(row(0, 0x31, 0x32),), form=form)
    scenario("replace_first_of_three_%s" % form, form=form,
             rows=(row(0, 0x31, 0x32), row(3, 0x33, 0x34), row(9, 0x35, 0x36)))
    scenario("insert_before_%s" % form, rows=(row(3, 0x33, 0x34), row(9, 0x35, 0x36)), form=form)
    scenario("other_rebalance_%s" % form, rows=(row(0, 0x31, 0x32, erc=OTHER),), form=form)
    scenario("other_treasury_evm_%s" % form, rows=(row(0, 0x31, 0x32, tea=OTHER),), form=form)
    scenario("other_both_%s" % form, rows=(row(0, 0x31, 0x32, tea=OTHER, erc=OTHER),), form=form)
HEADER = ("scenario\ttoken\tvote\ttokens\tcontract\troles\trows\tstake\tcode\tusers\treply\tstake_calls\taccount_reads\t"
          "rows_after")


def run(image, copy, sc, patches=None, seen=None):
    label, start = copy[:2]
    stake_check, shift = ARMS[label][2:]
    m = Machine(image, patches)
    m.memory.reset()
    m.step_limit = 200000
    mem, w, r = m.memory, m.memory.write, m.memory.read
    heap = T.Heap(m)
    live, stakes, reads = {}, [], []

    def alloc(mm):
        at = heap.take(mm.regs[RDI], 0x4D)
        live[at] = mm.regs[RDI]
        mm.regs[RAX] = at

    def free(mm):
        if mm.regs[RDI] in live and live.pop(mm.regs[RDI]) != mm.regs[RSI]:
            raise Halt("free size")

    def memcpy(mm):
        mem.copy(mm.regs[RDI], mm.regs[RSI], mm.regs[RDX])
        mm.regs[RAX] = mm.regs[RDI]

    def memcmp(mm):
        n = mm.regs[RDX]
        a, b = (mem.bytes_at(mm.regs[reg], n) if n else b"" for reg in (RDI, RSI))
        mm.regs[RAX] = 0 if a == b else (1 if a > b else (1 << 64) - 1)

    def stake(mm):
        if mm.regs[RSI] != V.STATE:
            raise Halt("stake check state")
        word = sc["stake"][len(stakes)]
        stakes.append("%s/%d" % (tag(mem.bytes_at(mm.regs[RDX], 20)), mm.regs[RCX] & 0xFFFFFFFF))
        out = mm.regs[RDI]
        mem.put_bytes(out, bytes([0x77]) * 0x70)
        w(out, 2, V.OK if word is None else word)
        w(out + 8, 8, 0x1234)
        mm.regs[RAX] = out

    def account(mm):
        if mm.regs[RSI] != V.STATE + shift + 0x1108:
            raise Halt("account store")
        reads.append(tag(mem.bytes_at(mm.regs[RDX], 20)))
        out = mm.regs[RDI]
        mem.put_bytes(out, bytes([0x3C]) * 0x28 + bytes(0x21))
        if sc["code"]:
            w(out + 0x28, 1, 1)
            mem.put_bytes(out + 0x29, dict(empty=EMPTY_CODE, other=b"\x9A" * 32, zero=bytes(32))[sc["code"]])
        mm.regs[RAX] = out

    def stop(what):
        def hook(mm):
            raise Halt(what)
        return hook

    imports = {slot: 0x7700000000 + slot for slot in (V.MEMCPY, V.BCMP, V.MEMCMP, V.MEMMOVE)}
    mem.statics.update(V.SLOTS)
    mem.statics.update(imports)
    mem.statics[ACCOUNT_SLOT] = ACCOUNT
    m.calls = {stake_check: stake}
    m.slots = {V.ALLOC: alloc, V.ALLOC_ERROR: stop("allocation error"), V.FREE: free, ACCOUNT: account,
               imports[V.MEMCPY]: memcpy, imports[V.MEMMOVE]: memcpy, imports[V.BCMP]: memcmp,
               imports[V.MEMCMP]: memcmp}
    m.real = REAL

    mem.put_bytes(V.STATE, bytes(0x5800))
    tokens = heap.take(0x200, 0x2E)
    w(tokens + 0x12C, 1, 0 if sc["contract"] is None else 1)
    mem.put_bytes(tokens + 0x12D, user(sc["contract"] or 0xEE))
    w(V.STATE + 0xB0, 8, tokens)
    w(V.STATE + 0xB8, 8, sc["tokens"])
    T.put_map(heap, V.STATE + shift + 0x3968, "rows",
              [(user(who), b"\x35" * 4 + struct.pack("<QB7x", token, role)) for who, token, role in sorted(sc["roles"])],
              None, 0x28)
    items = [(struct.pack("<Q", token), KEPT + b"".join(user(x) for x in rest) + b"\x01" + b"\x35" * 7)
             for token, *rest in sorted(sc["rows"])]
    T.put_map(heap, V.STATE + 0x398, sc["form"], items, None, 0xA8)
    users = heap.take(0x100, 0x2F)
    for who in sc["users"]:
        mem.put_bytes(users + 0x48, user(who))
    w(V.STATE + shift + 0x970, 8, users)
    w(V.STATE + shift + 0x978, 8, len(sc["users"]))

    mem.put_bytes(V.VOTE, b"\xC5" * 0xB0)
    w(V.VOTE, 8, V.NICHE + 6)
    w(V.VOTE + 8, 8, sc["token"])
    for i, who in enumerate(sc["vote"]):
        mem.put_bytes(V.VOTE + 0x10 + 20 * i, user(who))
    mem.put_bytes(V.OUT, b"\xEE" * 0x70)
    ret = m.run(start, {RDI: V.OUT, RSI: V.VOTE, RDX: V.STATE})
    if seen is not None:
        seen |= m.seen
    if ret != V.OUT:
        raise Halt("return value is not the reply pointer")
    if live:
        raise Halt("%d allocations are left" % len(live))
    word = r(V.OUT, 2)
    reply = "ok" if word == V.OK else "%#x" % word
    if word == 0xFA or word in sc["stake"]:
        reply += ":%d" % r(V.OUT + 8, 8)
    after = []
    for k, v in T.read_map(m, V.STATE + 0x398, None, 0xA8, 8):
        history = mem.bytes_at(v, 0x48)
        kind = "kept" if history == KEPT else "new" if history == NEW else "BAD"
        after.append("%d=%s/%d/%s" % (r(k, 8), "/".join(tag(mem.bytes_at(v + 0x48 + 20 * i, 20)) for i in range(4)),
                                      r(v + 0x98, 1), kind))
    cell = lambda xs: ",".join(xs) or "-"  # noqa: E731
    return [sc["name"], str(sc["token"]), "/".join("%02x" % x for x in sc["vote"]), str(sc["tokens"]),
            "-" if sc["contract"] is None else "%02x" % sc["contract"],
            cell("%02x=%d/%d" % x for x in sorted(sc["roles"])),
            cell("%d=%s" % (x[0], "/".join("%02x" % y for y in x[1:])) for x in sorted(sc["rows"])),
            cell("ok" if x is None else "%#x" % x for x in sc["stake"]), sc["code"] or "-",
            cell("%02x" % x for x in sc["users"]), reply, cell(stakes), cell(reads), cell(after)]


def table(image, copy, patches=None, seen=None):
    lines = [HEADER]
    for sc in SCENARIOS:
        try:
            lines.append("\t".join(run(image, copy, sc, patches, seen)))
        except Halt as e:
            lines.append("%s\thalt:%s" % (sc["name"], e))
    return "\n".join(lines) + "\n"


def mutants(image, copy, base):
    label = copy[0]
    seen = set()
    table(image, copy, seen=seen)
    rows = []
    for start, size in zip(ARMS[label][:2], SIZES):
        for ins in V.decode_range(image, start, start + size):
            if ins.op != "jcc":
                continue
            if ins.va not in seen:
                rows.append((label, ins.va, "unreached"))
                continue
            at = ins.va + (1 if image.blob[image.offset(ins.va)] == 0x0F else 0)
            flipped = image.blob[image.offset(at)] ^ 1
            rows.append((label, ins.va, "killed" if table(image, copy, {at: flipped}) != base else "SURVIVED"))
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--no-mutants", action="store_true")
    args = ap.parse_args()
    image = V.load_image()
    print("target", V.SHA256)
    relative = image.relative()
    if relative.get(ACCOUNT_SLOT) != ACCOUNT:
        raise SystemExit("slot %#x" % ACCOUNT_SLOT)
    sized = [(va, size) for arm in ARMS.values() for va, size in zip(arm[:2], SIZES)]
    for start, size in sized + [(va, None) for va in sorted(REAL - V.REAL)]:
        s, e = image.exact_fde(start)
        if s != start or size not in (None, e - s):
            raise SystemExit("FDE %#x: %#x..%#x" % (start, s, e))
    tables = {c[0]: table(image, c) for c in V.COPIES}
    good = tables["central"]
    if "halt:" in good or "BAD" in good:
        raise SystemExit("halted:\n" + "\n".join(x for x in good.splitlines() if "halt:" in x or "BAD" in x))
    if len(set(tables.values())) != 1:
        raise SystemExit("the copies differ")
    print("%d scenarios, identical in the three copies" % len(SCENARIOS))
    if args.write:
        TABLE.write_text(good)
    elif TABLE.read_text() != good:
        raise SystemExit("aqav2.tsv differs from the derived table")
    if not args.no_mutants:
        rows = [x for c in V.COPIES for x in mutants(image, c, good)]
        text = "copy\taddress\tresult\n" + "".join("%s\t%#x\t%s\n" % x for x in rows)
        if args.write:
            MUTANTS.write_text(text)
        elif MUTANTS.read_text() != text:
            raise SystemExit("aqav2-mutants.tsv differs from the derived table")
        kinds = [x[2] for x in rows]
        print("conditional jumps: %d, killed %d, unreached %d, survived %d" % (
            len(rows), kinds.count("killed"), kinds.count("unreached"), kinds.count("SURVIVED")))
        if "SURVIVED" in kinds:
            raise SystemExit("a reached mutant survived")
    print("PASS")


if __name__ == "__main__":
    main()

"""Tests for tools/lazy_resolver_115.py (run directly; no pytest
on this VM).

Usage (from the repository root):
    python3 tests/test_lazy_resolver_115.py
"""

import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import lazy_resolver_115 as model

CHECKS = [0]


def check(cond, label):
    CHECKS[0] += 1
    if not cond:
        raise AssertionError("check failed: %s" % label)


def make_slot(value, skip=False, owned=None):
    def slot(_node, out):
        out["value"] = value
        out["skip_cache"] = skip
        out["owned"] = owned
    return slot


def chain_of(winners):
    """winners maps 1-based level -> slot (None = canonical).
    Builds a chain long enough for the level, all canonical
    elsewhere, terminated by a None next at the far end."""
    top = max(winners) if winners else 1
    chain = {}
    for level in range(1, top + 2):
        nxt = level + 1 if level <= top else None
        chain[level] = {"slot24": winners.get(level),
                        "next": nxt}
    return chain


def main():
    # Fresh owner state.
    owner = model.fresh_owner(chain_head=1)
    check(owner["cb8"] == model.SENTINEL, "fresh cb8 is the sentinel")
    check(owner["c70"] == 1, "fresh c70 is the chain head")
    check(owner["c18"] == 0 and owner["c60"] == 0 and owner["c30"] == 0,
          "fresh gate fields are zero")

    # Already-resolved owner: the resolver returns at once.
    owner = {"cb8": 0x1234, "c70": 1, "c18": 0, "c60": 0, "c30": 0}
    invoked = []
    installed, freed = model.resolve(
        owner, chain_of({1: make_slot(7)}), invoked)
    check(installed is False, "resolved owner installs nothing")
    check(freed == [], "resolved owner frees nothing")
    check(invoked == [], "resolved owner invokes no slot")
    check(owner["cb8"] == 0x1234, "resolved owner cb8 unchanged")

    # Winner at each inline level 1..5.
    for level in (1, 2, 3, 4, 5):
        owner = model.fresh_owner(chain_head=1)
        invoked = []
        installed, freed = model.resolve(
            owner, chain_of({level: make_slot(0x100 + level)}), invoked)
        check(installed is True, "level %d installs" % level)
        check(owner["cb8"] == 0x100 + level,
              "level %d installs its value" % level)
        check(invoked == [level], "level %d invokes only its slot" % level)
        check(freed == [], "level %d frees nothing" % level)

    # Winner deeper in the canonical continuation: levels 6,
    # 13, 14 (last compared level), 15 (first level of the
    # recursed continuation) and 23 (its unconditional call).
    for level in (6, 13, 14, 15, 23):
        owner = model.fresh_owner(chain_head=1)
        invoked = []
        installed, freed = model.resolve(
            owner, chain_of({level: make_slot(0x200 + level)}), invoked)
        check(installed is True, "deep level %d installs" % level)
        check(owner["cb8"] == 0x200 + level,
              "deep level %d installs its value" % level)
        check(invoked == [level],
              "deep level %d invokes only its slot" % level)

    # The skip-cache bool: true means no install, but the
    # owned pointer is still freed.
    owner = model.fresh_owner(chain_head=1)
    invoked = []
    installed, freed = model.resolve(
        owner, chain_of({2: make_slot(0x55, skip=True, owned="buf")}),
        invoked)
    check(installed is False, "skip-cache installs nothing")
    check(owner["cb8"] == model.SENTINEL, "skip-cache leaves the sentinel")
    check(freed == ["buf"], "skip-cache still frees the owned pointer")
    check(invoked == [2], "skip-cache still invokes the winner")

    # Normal install frees the owned pointer too.
    owner = model.fresh_owner(chain_head=1)
    installed, freed = model.resolve(
        owner, chain_of({1: make_slot(0x77, owned="buf2")}))
    check(installed is True, "normal install installs")
    check(freed == ["buf2"], "normal install frees the owned pointer")
    check(owner["cb8"] == 0x77, "normal install stores the value")

    # No owned pointer means nothing freed.
    owner = model.fresh_owner(chain_head=1)
    installed, freed = model.resolve(owner, chain_of({1: make_slot(9)}))
    check(freed == [], "no owned pointer frees nothing")

    # Two racing resolvers: both run their slot calls (the
    # barrier inside the callbacks guarantees both passed the
    # sentinel check before either installs), exactly one
    # installs, and both free their owned pointers.
    owner = model.fresh_owner(chain_head=1)
    lock = threading.Lock()
    barrier = threading.Barrier(2)
    results = []

    def race_slot(value):
        def slot(_node, out):
            barrier.wait(timeout=10)
            out["value"] = value
            out["skip_cache"] = False
            out["owned"] = "r%d" % value
        return slot

    def race(value):
        inv = []
        res = model.resolve(
            owner, chain_of({1: race_slot(value)}), inv, lock=lock)
        results.append(res)

    threads = [threading.Thread(target=race, args=(0xA1,)),
               threading.Thread(target=race, args=(0xB2,))]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    check(sum(1 for ok, _f in results if ok) == 1,
          "race installs exactly once")
    check(owner["cb8"] in (0xA1, 0xB2), "race installs one of the values")
    check(sorted(f for _ok, f in results for f in f) == ["r161", "r178"],
          "race frees both owned pointers")

    # A null chain head or a null link where the walk must
    # dereference it is a model error, like the binary fault.
    owner = model.fresh_owner(chain_head=None)
    try:
        model.resolve(owner, {})
        check(False, "null chain head must raise")
    except ValueError:
        check(True, "null chain head raises")
    owner = model.fresh_owner(chain_head=1)
    try:
        model.resolve(owner, {1: {"slot24": None, "next": None}})
        check(False, "null chain link must raise")
    except ValueError:
        check(True, "null chain link raises")

    # The call-site gate in 0x5f0e890.
    check(model.callsite_gate({"c18": 1, "c60": 0, "c30": 0}) is True,
          "gate runs when c18 set and no small table")
    check(model.callsite_gate({"c18": 0, "c60": 0, "c30": 0}) is False,
          "gate skips when c18 clear")
    check(model.callsite_gate({"c18": 1, "c60": 1, "c30": 1}) is False,
          "gate skips when small table installed and c30 set")
    check(model.callsite_gate({"c18": 1, "c60": 1, "c30": 0}) is True,
          "gate runs when c30 clear despite the small table")
    check(model.callsite_gate({"c18": 1, "c60": 0, "c30": 1}) is True,
          "gate runs when c60 clear despite c30 set")
    # Widths and read order from callsite.txt: c60/c18 are qwords
    # (mov/test), c30 is one byte (cmpb at 0x5f0ef28), and the
    # c60/c30 divert arm runs before c18 is loaded.
    check(model.callsite_gate({"c18": 1, "c60": 1, "c30": 0x100}) is True,
          "c30 0x100 is the clear flag byte, gate runs")
    check(model.callsite_gate({"c18": 1, "c60": 1, "c30": 0x101}) is False,
          "c30 0x101 is flag byte 1, gate diverted")
    check(model.callsite_gate({"c18": 1 << 64, "c60": 0, "c30": 0}) is False,
          "c18 wraps to the zero qword, gate skips")
    check(model.callsite_gate({"c18": 1, "c60": 1 << 64, "c30": 1}) is True,
          "c60 wraps to the zero qword, c30 unread, gate runs")
    check(model.callsite_gate({"c60": 1, "c30": 1}) is False,
          "divert arm returns before c18 is read")

    # Chain helpers.
    chain = chain_of({3: make_slot(1)})
    check(model.chain_depth_to_winner(chain, 1) == 2,
          "depth to a level-3 winner is 2")
    check(model.chain_depth_to_winner(chain_of({}), 1) is None,
          "no winner means no depth")
    check(model.winner_at_level(chain, 1, 3) == 3, "winner at level 3")
    check(model.winner_at_level(chain, 1, 1) == 1, "winner at level 1")
    check(model.winner_at_level(chain, 1, 99) is None,
          "winner past the end is None")

    # Constants pinned to the binary.
    check(model.SENTINEL == 0xFFFFFFFFFFFFFFFF, "sentinel is -1")
    check(model.SENTINEL_CONSTANT_BYTES ==
          bytes.fromhex("ffffffffffffffff0000000000000000"),
          "sentinel constant bytes")
    check(model.CANONICAL == 0x5D4B100, "canonical address")
    check(model.GOT_CANONICAL_SLOT == 0x64ED3E8, "canonical GOT slot")
    check(model.INLINE_LEVELS == 4, "four inline levels")
    check(model.CANONICAL_LEVELS == 8, "eight canonical levels")
    check(model.RESOLVER == 0x5F074E0, "resolver address")
    check(model.ONCE_HELPER == 0x5F07490, "once helper address")
    check(model.ONCE_PREDICATE == 0x5F07300, "once predicate address")
    check(model.CHAIN_LINK == 0x20, "chain link offset")
    check(model.SLOT24 == 0xC0, "slot 0xc0 offset")

    # The canonical walk on its own: it advances past the
    # entry node first, then finds the winner.
    out = {"value": 0, "skip_cache": False, "owned": None}
    invoked = []
    model.canonical_walk(chain_of({2: make_slot(0x42)}), 1, out, invoked)
    check(invoked == [2], "canonical walk finds the level-2 winner")
    check(out["value"] == 0x42, "canonical walk returns the winner value")

    owner = {"cb8": -1, "c70": 1, "c18": 0, "c60": 0, "c30": 0}
    invoked = []
    installed, freed = model.resolve(
        owner, chain_of({1: make_slot(0x99)}), invoked)
    check(installed is True, "cb8 -1 is the sentinel and resolves")
    check(invoked == [1], "cb8 -1 invokes the winner")
    check(owner["cb8"] == 0x99, "cb8 -1 installs its value")

    owner = {"cb8": model.SENTINEL + 2 ** 64, "c70": 1,
             "c18": 0, "c60": 0, "c30": 0}
    invoked = []
    installed, freed = model.resolve(
        owner, chain_of({1: make_slot(0x98)}), invoked)
    check(installed is True, "wide cb8 sentinel resolves")
    check(owner["cb8"] == 0x98, "wide cb8 sentinel installs")

    owner = {"cb8": 0x1234 + 2 ** 64, "c70": 1,
             "c18": 0, "c60": 0, "c30": 0}
    invoked = []
    installed, freed = model.resolve(
        owner, chain_of({1: make_slot(7)}), invoked)
    check(installed is False, "wide resolved cb8 installs nothing")
    check(invoked == [], "wide resolved cb8 invokes no slot")
    check(owner["cb8"] == 0x1234 + 2 ** 64,
          "wide resolved cb8 representation unchanged")

    owner = model.fresh_owner(chain_head=1)
    installed, freed = model.resolve(
        owner, chain_of({1: make_slot(0x97, skip=0x100)}))
    check(installed is True, "skip flag 0x100 reads as false byte")
    check(owner["cb8"] == 0x97, "skip flag 0x100 installs")

    owner = model.fresh_owner(chain_head=1)
    installed, freed = model.resolve(
        owner, chain_of({1: make_slot(0x96, skip=0x101,
                                      owned="buf3")}))
    check(installed is False, "skip flag 0x101 reads as true byte")
    check(owner["cb8"] == model.SENTINEL,
          "skip flag 0x101 leaves the sentinel")
    check(freed == ["buf3"], "skip flag 0x101 still frees owned")

    owner = model.fresh_owner(chain_head=1)

    def sentinel_slot(_node, out):
        owner["cb8"] = -1
        out["value"] = 0x95
        out["skip_cache"] = False
        out["owned"] = None

    installed, freed = model.resolve(
        owner, chain_of({1: sentinel_slot}))
    check(installed is True,
          "cmpxchg compare reads cb8 -1 as the sentinel")
    check(owner["cb8"] == 0x95, "cmpxchg over cb8 -1 installs")

    owner = {"cb8": True, "c70": 1, "c18": 0, "c60": 0, "c30": 0}
    try:
        model.resolve(owner, chain_of({1: make_slot(7)}))
        check(False, "bool cb8 must raise")
    except ValueError:
        check(True, "bool cb8 raises")

    # Respelled field/node keys refuse; unread arms stay unread.
    class Resp(str):
        pass
    def respell(record, name):
        record[Resp(name)] = record.pop(name)
        return record
    for owner in (respell(model.fresh_owner(chain_head=1), "cb8"),
                  respell(model.fresh_owner(chain_head=1), "c70")):
        try:
            model.resolve(owner, chain_of({1: make_slot(7)}))
            check(False, "respelled owner key must raise")
        except KeyError:
            check(True, "respelled owner key raises")
    owner = model.fresh_owner(chain_head=1)
    chain = chain_of({1: make_slot(7)})
    respell(chain[1], "slot24")
    try:
        model.resolve(owner, chain)
        check(False, "respelled slot24 must raise")
    except KeyError:
        check(True, "respelled slot24 raises")
    check(owner["cb8"] == model.SENTINEL,
          "respelled slot24 installs nothing")
    # A bool/float node id does not alias node 1.
    for bad_head in (True, 1.0):
        owner = model.fresh_owner(chain_head=bad_head)
        try:
            model.resolve(owner, chain_of({1: make_slot(7)}))
            check(False, "aliasing node id must raise")
        except KeyError:
            check(True, "aliasing node id raises")
    # The slot callback respelling out/cb8 keys refuses the install.
    owner = model.fresh_owner(chain_head=1)
    def respelling_slot(_node, out):
        respell(out, "value")
        out[Resp("value")] = 7
        out["skip_cache"] = False
        out["owned"] = None
    try:
        model.resolve(owner, chain_of({1: respelling_slot}))
        check(False, "respelled out value must raise")
    except KeyError:
        check(True, "respelled out value raises")
    check(owner["cb8"] == model.SENTINEL,
          "respelled out value installs nothing")
    # Gate divert arm never reads a respelled c18.
    check(model.callsite_gate(
        respell({"c18": 1, "c60": 1, "c30": 1}, "c18")) is False,
        "divert arm leaves respelled c18 unread")

    # Zero 64-bit owned pointer qword (0 or 1<<64) skips delete[] per 0x5f075bf.
    for zero in (0, 1 << 64):
        def cb_zero(nid, out, z=zero):
            out["value"] = 0x42
            out["skip_cache"] = False
            out["owned"] = z
        own_z = model.fresh_owner(chain_head=1)
        inst_z, freed_z = model.resolve(own_z, {1: {"slot24": cb_zero, "next": None}})
        check(inst_z is True and freed_z == [], "zero owned qword skips delete[]")
    def cb_nonzero(nid, out):
        out["value"] = 0x43
        out["skip_cache"] = False
        out["owned"] = 1
    own_nz = model.fresh_owner(chain_head=1)
    inst_nz, freed_nz = model.resolve(own_nz, {1: {"slot24": cb_nonzero, "next": None}})
    check(inst_nz is True and freed_nz == [1], "non-zero owned qword still frees")

    print("all %d checks passed" % CHECKS[0])


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""RE-010 #3924: the l1 vote tracker chain with the real chain-set selectors behind 0x4224b30.

Static only. The pinned ELF is read and its instructions are interpreted by tools/x86_115.py; it is never executed.
This re-derives every claim of README.md:

* 0x4224b30 reads its protected owners through an inlined copy of selector B 0x46f40b0: `cmp $0x3,%bpl` then the
  LazyLock 0x64fdb90 (state word 0x64fdba8) for chain 3, `call *0x64e5be8` (selector A 0x46f3fc0) otherwise. The
  witness bytes of both sites and of 0x46f40b0 are checked;
* chain.tsv: the harness of RE-010-node115-vote-tracker-live-signers (tracker 0x3691520 with 0x4224b30, 0x4224130 and
  0x3f0e460 interpreted), with its protected-key stub removed: selector A, std Once::call, the LazyLock closure and
  the static initialisers of RE-008-i3928-protected-set-selectors-emulation run on target bytes from the file state
  of the .data window 0x64fdb30..0x64fdbd0. Owners include the real protected keys. Every builder output must equal
  the RE-008 Python mirror given the selector-B set of the chain (taken from the i3928 packet's own selector run);
* corruption controls: each patched byte must change chain.tsv.

Without --write the derived table must equal chain.tsv byte for byte; --write regenerates it. Standard library only.

    python3 research/work-items/RE-010-node115-vote-tracker-chain-selectors/verify.py [--write]
"""

import argparse
import importlib.util
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from x86_115 import SHA256, Halt, Machine, load_image  # noqa: E402


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, HERE.parent / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# Both are pinned by their packets' MANIFEST.sha256.
ls = _load("vote_tracker_live_signers", "RE-010-node115-vote-tracker-live-signers/verify.py")
sel = _load("protected_set_selectors", "RE-008-i3928-protected-set-selectors-emulation/emulate.py")
tw = ls.tw

TABLE = HERE / "chain.tsv"
SITES = {
    0x4224B4E: "4080fd03",          # cmp $0x3,%bpl
    0x4224B5C: "8b0546902d02",      # mov 0x64fdba8(%rip),%eax   LazyLock state of 0x64fdb90
    0x4224B62: "488d1d27902d02",    # lea 0x64fdb90(%rip),%rbx
    0x4224BAD: "ff1535102c02",      # call *0x64e5be8             selector A
    0x4224CA0: "4080fd03",
    0x4224CAE: "8b05f48e2d02",
    0x4224CBC: "488d05cd8e2d02",
    0x4224CC9: "ff15190f2c02",
    0x46F40B0: "4080ff03",          # selector B: cmp $0x3,%dil
    0x46F40B6: "8b05ec9ae001",      # mov 0x64fdba8(%rip),%eax
    0x46F40C0: "488d05c99ae001",    # lea 0x64fdb90(%rip),%rax
    0x46F40CC: "ff25161bdf01",      # jmp *0x64e5be8             other chains: selector A
}

# ------------------------------------------------- addresses: synthetic oXX/sXX plus the real 20-byte keys
_addr, _name = tw.addr, tw.name


def addr(i):
    i = int(i)
    return i.to_bytes(20, "big") if i > 0xFF else _addr(i)


def name(a):
    n = _name(a)
    return "o" + a.hex() if n.startswith("?") else n


def fmt(i):
    i = int(i)
    return "o%02x" % i if i <= 0xFF else "o%040x" % i


class K(int):
    """An owner/signer number ordered as its 20-byte address (the harness sorts scenario keys before writing the
    L1Map rows, and synthetic and real addresses do not sort alike as numbers)."""

    def _k(self, other):
        return addr(int(self)), addr(int(other))

    def __lt__(self, other):
        a, b = self._k(other)
        return a < b

    def __gt__(self, other):
        a, b = self._k(other)
        return a > b

    def __le__(self, other):
        a, b = self._k(other)
        return a <= b

    def __ge__(self, other):
        a, b = self._k(other)
        return a >= b

    __hash__ = int.__hash__


for _mod in (tw, ls):
    _mod.addr, _mod.name = addr, name


def setup_text(sc):
    names = ls.names
    return ";".join([
        "mode=%d" % sc["mode"], "cap=%s" % ("-" if sc["cap"] is None else sc["cap"]), "min=%d" % sc["min"],
        "protected=%s" % (",".join(fmt(i) for i in sorted(sc["protected"])) or "none"),
        "a_set=%s" % (",".join(fmt(i) for i in sorted(sc["a_set"])) or "none"),
        "stakes=%s:%s" % (sc["sform"], names(sc["stakes"], lambda k, v: "%s=%d/%d" % (fmt(k), *v))),
        "profiles=%s" % names(sc["profiles"], lambda k, v: "%s>%s" % (fmt(k), ls.key_name(v))),
        "self=%s" % names(sc["self"], lambda k, v: "%s=%d" % (fmt(k), v)),
        "set=%s" % (",".join(fmt(i) for i in sorted(sc["set"])) or "none"), "second=%r" % sc["second"]])


ls.setup_text = setup_text


def selector_sets(image):
    """{(selector, chain): [key ints]} from the i3928 packet's own selector run (part 1 of its emulate.py)."""
    out = {}
    for _, case, _, result, detail in sel.run_selectors(image):
        if case.startswith(("A_chain", "B_chain")) and result.startswith("static="):
            keys = detail.split(";")[0].split("=")[1].split("+")
            out[(case[0], int(case[-1]))] = [int(k, 16) for k in keys]
    return out


class Run(ls.Run):
    """The live-signers chain harness with the real selectors and lazy statics instead of the protected stub."""

    def __init__(self, image, real, patches=None):
        super().__init__(image, real | set(sel.REAL), patches)
        m = self.m
        del m.slots[ls.PROTECTED_FN]
        rel = image.relative()
        for slot, target in rel.items():
            m.memory.statics.setdefault(slot, target)
        m.memory.statics[0x64F01D8] = 0          # shared OnceLock already initialised (as in the i3928 harness)
        fresh = bytearray(image.blob[image.offset(sel.DATA[0]):image.offset(sel.DATA[1])])
        for at in range(*sel.DATA, 8):
            if at in rel:
                fresh[at - sel.DATA[0]:at - sel.DATA[0] + 8] = rel[at].to_bytes(8, "little")
        self.fresh, self.region = bytes(fresh), bytearray(fresh)
        orig = m.memory.locate

        def locate(at, count):
            if sel.DATA[0] <= at and at + count <= sel.DATA[1]:
                return self.region, at - sel.DATA[0]
            return orig(at, count)
        m.memory.locate = locate
        step = m.step

        def counted(row):                        # protected-key reads through selector A (two per build)
            if row.va == sel.SEL_A:
                self.protected_calls += 1
            return step(row)
        m.step = counted

    def reset(self, sc):
        self.region[:] = self.fresh              # every LazyLock back to its file state (state word 3)
        super().reset(sc)

    def put_staking(self, sc):
        super().put_staking(dict(sc, protected=(), mode=4))


# ---------------------------------------------------------------- scenarios
SCENARIOS = []
KEYS = {k: int.from_bytes(v, "big") for k, v in sel.KEYS.items() if k != "plain"}
SANDBOX, TESTNET, MAINNET, WRAPPER = KEYS["sandbox0"], KEYS["testnet0"], KEYS["mainnet0"], KEYS["wrapper"]
REALS = (SANDBOX, TESTNET, MAINNET, WRAPPER)


def scenario(nm, chain, sets, **kw):
    stakes = {**{K(i): v for i, v in ls.FOUR.items()}, **{K(k): (60, 600) for k in REALS}}
    profiles = {**{K(i): i for i in ls.FOUR}, **{K(k): 0xE1 + j for j, k in enumerate(REALS)}}
    sc = dict(ls.BASE, name=nm, mode=chain, stakes=stakes, profiles=profiles, min=25,
              self={K(0x40): 30, K(0x30): 30}, set=sorted(K(i) for i in ls.FOUR),
              protected=tuple(K(k) for k in sets[("B", chain)]), a_set=tuple(K(k) for k in sets[("A", chain)]),
              steps=["%s:k1" % fmt(k) for k in REALS] + ["o40:k1", "o30:k1", "o20:k2"])
    sc.update(kw)
    SCENARIOS.append(sc)


def scenarios(image):
    sets = selector_sets(image)
    if set(sets[("B", 3)]) - set(sets[("A", 3)]) != {WRAPPER}:
        raise SystemExit("selector sets: chain 3 B minus A is not the wrapper key")
    SCENARIOS.clear()
    for chain in (1, 2, 3):
        scenario("chain%d_real_selectors" % chain, chain, sets)
    scenario("chain3_cap_two", 3, sets, cap=2)
    scenario("chain1_cap_two", 1, sets, cap=2)
    return sets


def table(image, real, patches=None):
    run = Run(image, real, patches)
    lines = [ls.HEADER]
    for sc in SCENARIOS:
        try:
            for row in ls.rows(run, dict(sc)):
                lines.append("\t".join([sc["name"]] + row))
        except Halt as e:
            lines.append("%s\thalt:%s" % (sc["name"], e))
    return "\n".join(lines) + "\n"


CONTROLS = (
    ("builder_chain_test_3_to_4", {0x4224B51: (0x03, 0x04), 0x4224CA3: (0x03, 0x04)}),
    ("wrapper_extra_key_byte", {0x46E7FAE: (0x49, 0x48)}),
    ("tag2_key_byte", {0x46E8813: None}),
)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    image = load_image()
    blob = image.blob
    print("target", SHA256)
    for va, hexes in SITES.items():
        want = bytes.fromhex(hexes)
        off = image.offset(va)
        if blob[off:off + len(want)] != want:
            raise SystemExit("witness bytes differ at %#x: %s" % (va, blob[off:off + len(want)].hex()))
    rel = image.relative()
    if rel.get(ls.PROTECTED_SLOT) != sel.SEL_A or rel.get(sel.SLOT_B) != sel.SEL_B:
        raise SystemExit("selector slots")
    print("0x4224b30 sites 0x4224b4e / 0x4224ca0: chain 3 -> LazyLock 0x64fdb90 (selector B's set), else slot "
          "0x64e5be8 -> 0x46f3fc0; 0x46f40b0 has the same shape (%d witnesses)" % len(SITES))
    sets = scenarios(image)
    for (s, c), keys in sorted(sets.items()):
        print("selector %s chain %d: %s" % (s, c, " ".join("%040x" % k for k in keys)))
    real = ls.real_set()
    text = table(image, real)
    if "halt:" in text:
        raise SystemExit("a scenario halted:\n" + text)
    body = [r.split("\t") for r in text.splitlines()[1:]]
    counts = {}
    for r in body:
        if r[2] not in ("setup", "edit"):
            counts[r[3]] = counts.get(r[3], 0) + 1
    print("rows: %d;" % len(body), ", ".join("%s %d" % kv for kv in sorted(counts.items())))
    # The same chain-3 scenario against the mirror with selector A's set must differ (the wrapper key).
    sc3 = next(sc for sc in SCENARIOS if sc["name"] == "chain3_real_selectors")
    with_a = ls.sw.model(ls.model_input(dict(sc3, protected=sc3["a_set"])))
    with_b = ls.sw.model(ls.model_input(sc3))
    print("chain 3 mirror: selector-B set gives %d active signers, selector-A set %d" % (len(with_b), len(with_a)))
    if with_a == with_b:
        raise SystemExit("chain 3: the A and B sets give the same builder output")
    for nm, patch in CONTROLS:
        patches = {}
        for va, pair in patch.items():
            old = blob[image.offset(va)]
            new = old ^ 1 if pair is None else pair[1]
            if pair is not None and old != pair[0]:
                raise SystemExit("control %s: byte at %#x is %#x" % (nm, va, old))
            patches[va] = new
        mutated = table(image, real, patches)
        changed = sum(1 for x, y in zip(text.splitlines(), mutated.splitlines()) if x != y)
        if not changed:
            raise SystemExit("control %s undetected" % nm)
        print("control %-26s %s changes %d rows" % (nm, ",".join("%#x" % v for v in patches), changed))
    if args.write:
        TABLE.write_text(text)
        print("wrote", TABLE.relative_to(ROOT))
    elif TABLE.read_text() != text:
        raise SystemExit("chain.tsv differs from the derived table")
    else:
        print("chain.tsv matches")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""RE-009 #3923. Interpret two named checkpoint children in Linux node #115."""

import hashlib
import importlib.util
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SIBLING = HERE.parent / "RE-009-node115-abci-typed-checkpoint" / "verify.py"
spec = importlib.util.spec_from_file_location("typed", SIBLING)
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)
X, H, a, d, s, user, T, NIL = v.X, v.H, v.a, v.d, v.s, v.u, v.T, v.NIL
require = v.require

SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# ELF VAs of the Exchange jump table arms, calls, readers, stack destinations,
# result sizes, named child writers and displacements in each writer's image.
SLOTS = {
    41: (0x2FD89D5, 0x2FD89F8, 0x32AB7A0, 0x7C8, 120, 0x5675FC0, 0x40C0, 0x4C30),
    53: (0x2FD7B80, 0x2FD7B9B, 0x32E15C0, 0x41E0, 176, 0x5676590, 0x3858, 0x43C8),
}
THREAD = (0x46FA0F6, 0x46FA102, 0x46FA106, 0x46FA10F)
TRUE, FALSE, EMPTY, ZERO, ONE, TWO, THREE = map(H, ("c3", "c2", "90", "00", "01", "02", "03"))
EPOCH = s("1970-01-01T00:00:00")
U64_MAX = H("cfffffffffffffffff")
U32_MAX = H("ceffffffff")
U32_OVER = H("cf0000000100000000")
GAS = H("969205060708090a0b")
EVMBYTES = H("c420") + bytes(range(32))


def read_bytes(image, va, count):
    at = image.offset(va)
    return image.blob[at : at + count]


def static_checks(im):
    require(X.SHA256 == SHA256, "wrong target")
    v.check_fields(im)
    for slot, (arm, call, read, dest, size, write, compact, expanded) in SLOTS.items():
        table = 0x655820
        offset = struct.unpack("<i", read_bytes(im, table + slot * 4, 4))[0]
        require(table + offset == arm and im.fde(arm)[0] == 0x2FD7260, "Exchange arm")
        require(read_bytes(im, call - 13, 8) == H("488dbc24380b0000"), "out pointer")
        ins = X.decode(lambda va, n: read_bytes(im, va, n), call)
        require(ins.op == "call" and ins.target == read, "visitor callee")
        for layout, off in (("compact", compact), ("expanded", expanded)):
            require(v.offset(im, v.EXCHANGE[slot], layout) == off, "writer source")
        print(f"slot {slot} arm={arm:#x} call={call:#x} copy=+{dest:#x}/{size} bytes "
              f"read={read:#x}..{im.exact_fde(read)[1]:#x} write={write:#x}..{im.exact_fde(write)[1]:#x}")
    operands = {
        0x2FD8A32: "488d8c24600b0000",
        0x2FD8A69: "48898424c8070000",
        0x2FD7BD1: "ba88000000",
        0x2FD7BD6: "488dbc2408420000",
        0x2FD7BEC: "4c89b424e0410000",
        0x38A762C: "4c8b25d57ec302",
        0x38A767E: "e86d5a94ff",
        0x38A76B8: "41ffd4",
        0x32E17F0: "0f12c0",
        0x5C46E43: "42f724aa",
        0x46FA0F6: "6441807f1000",
        0x46FA102: "644d8b2f",
        0x46FA106: "644d8b7708",
        0x46FA10F: "64498907",
    }
    for va, raw in operands.items():
        require(read_bytes(im, va, len(H(raw))) == H(raw), f"operand {va:#x}")


def make_reader(im):
    v.trackers._psllq(im)
    v.THREAD_OPS = (THREAD,)
    v.thread_state(im)
    v.emulate.READERS.update({i: row[2] for i, row in SLOTS.items()})
    reader = v.maps.Reader(im)
    libc = v.emulate.base.LIBC
    require(reader.syms.get(0x64DF508) == "memcpy", "delayed vector memcpy import")
    target = 0x7600002000 + 16 * list(libc).index("memcpy")

    # The caller saves the GOT entry into r12 before the first use. Resolve
    # the register call with the same libc hook as a memory-indirect call.
    class Machine(reader._machine):
        def __init__(m, *args, **kwargs):
            super().__init__(*args, **kwargs)
            m.memory.statics[0x64DF508] = target
            m.slots[target] = libc["memcpy"]

    reader._machine = Machine

    def movhlps(m, _):
        # movhlps xmm0,xmm0 duplicates the old high qword into the low lane.
        m.xmm[0] = (m.xmm[0] >> 64) * ((1 << 64) + 1)
        return 0x32E17F3

    def mul32(m, _):
        # mul dword ptr [rdx+r13*4]. The shared model handles only mul r/m64.
        addr = (m.regs[X.RDX] + m.regs[X.R13] * 4) & X.MASK[8]
        product = (m.regs[X.RAX] & X.MASK[4]) * m.memory.read(addr, 4)
        m.regs[X.RAX] = product & X.MASK[4]
        m.regs[X.RDX] = product >> 32
        m.cf = m.of = bool(m.regs[X.RDX])
        m.unsupported_flags.difference_update(("cf", "of"))
        m.unsupported_flags.update(("zf", "sf", "pf"))
        return 0x5C46E47

    v.emulate.base.PC_HOOKS.update({0x32E17F0: movhlps, 0x5C46E43: mul32})
    return reader


def record(**fields):
    return d([(s(k), val) for k, val in fields.items()])


def action(tag, **fields):
    return record(type=s(tag), **fields)


def delayed(act, source=None, uid=3, identifier=H("920102"), frontend=TRUE, expires=H("04")):
    return a([user(uid), act, identifier, frontend, expires, source or record(Broadcaster=user(1))])


def delayer(actions=EMPTY, counts=EMPTY, times=EMPTY, tail=H("000000")):
    return H("96") + actions + counts + times + tail


def queue(act):
    return delayer(v.pair(T, a([delayed(act)])), v.pair(user(3), ONE), tail=H("0102ca3fc00000"))


def priority(auctions=NIL, params=H("9102"), paid=EMPTY, rate=H("96010203c0c2c0"), mdb=H("09")):
    return a([auctions, params, paid, rate, mdb])


def samples():
    rows = [
        delayed(action("cancel", cancels=a([record(a=H("05"), o=H("cc89"))]), f=TRUE), expires=NIL),
        delayed(action("scheduleCancel", time=H("ce12345678")), record(Evm=EVMBYTES), 4,
                H("920506"), FALSE),
    ]
    yield "populated", 41, delayer(
        d([(T, a(rows)), (EPOCH, EMPTY)]),
        d([(user(4), ONE), (user(3), ONE)]),
        d([(user(4), T), (user(3), EPOCH)]),
        H("02ccffca80000000"),
    )
    yield "populated", 53, priority(
        a([a([GAS, record(Ip=H("c404c00002ff")), NIL]),
           a([H("9692020103c0050607"), NIL, record(Ip=H("947fcc800100"))])]),
        a([U64_MAX]),
        v.pairs([(user(4), H("940102d38000000000000000cf7fffffffffffffff")),
                 (user(3), H("940000ff00"))]),
        H("96ca8000000002ff04c305"),
        H("ccff"),
    )
    yield "alternate", 41, queue(action("noop"))
    yield "alternate", 53, priority(paid=v.pairs([(user(3), H("80")), (user(2), H("9403040000"))]))


def read(reader, slot, data, accept=True):
    r = v.read(reader, "exchange", slot, data)
    arm, pc, helper = SLOTS[slot][:3]
    require(r.arm == arm and (pc, helper) in r.calls, f"dispatch {slot}")
    if accept:
        require(r.status == "accepted" and not r.left, f"slot {slot} {r.status} {r.left} {r.text}")
    else:
        require(r.status in ("returned", "rejected") and r.error is not None, f"refusal {slot} {r.status}")
    return r


def write_both(reader, slot, result):
    dest, size, helper = SLOTS[slot][3:6]
    mem = result.m.memory
    material = mem.bytes_at(result.frame + dest, size)
    require(material == mem.bytes_at(result.frame + 0xB38, size), "Exchange scratch copy")
    key = ("exchange", slot)
    outputs = []
    for layout in ("compact", "expanded"):
        trace = []
        frame = v.write_frame(reader, {key: material}, mem, layout, trace)
        row, = (t for t in trace if (t["scope"], t["index"]) == key)
        start, end = row["begin"], row["end"]
        name = s(v.EXCHANGE[slot]["key"])
        require(row["target"] == hex(helper) and frame[start - len(name):start] == name, "wrong child")
        require(end > start, f"empty child {key}")
        outputs.append(frame[start:end])
    require(outputs[0] == outputs[1], f"{slot} compact/expanded mismatch")
    return outputs[0]


def replay(reader, slot, raw):
    result = read(reader, slot, raw)
    value = write_both(reader, slot, result)
    again = read(reader, slot, value)
    require(write_both(reader, slot, again) == value, f"second pass {slot}")
    return value, again


def resident_tag(r):
    """Read the sole delayed row in a one-clock fixture, after acceptance."""
    def word(addr):
        return r.m.memory.read(addr, 8)

    ring = r.frame + SLOTS[41][3]
    require(word(ring + 16) == 0 and word(ring + 24) == 1, "schedule ring")
    clock = word(ring + 8)
    require(word(clock + 32) == 1, "singleton queue")
    row = word(clock + 24)
    # 0x3d265a0 passes row+16 to 0x3714e60. The unsigned subtract falls
    # back to 20 for low words, including the subvariants of VoteGlobalAction.
    resident = word(row + 16)
    logical = resident - 0x86 if resident >= 0x86 else 20
    require(logical < 92, "invalid logical variant")
    return resident, logical


def check_actions(reader, reference):
    image = reader.im
    require(read_bytes(image, 0x3714E64, 18) == H("488b07482d86000000b914000000480f43c8"), "niche")
    require(read_bytes(image, 0x3714E76, 16) == H("488d053f7308fd48630c884801c1ffe1"), "jump")
    low, high = image.exact_fde(0x3714E60)
    table = 0x79C1BC
    destinations = []
    for index in range(92):
        offset = struct.unpack("<i", read_bytes(image, table + index * 4, 4))[0]
        require(low <= table + offset < high, f"action arm {index}")
        destinations.append(table + offset)
    # The alternate fixture is a one-clock, one-noop schedule. Reuse only
    # the surrounding fields, so an embedded 'id' or 'action' is unambiguous.
    prefix, suffix = reference.split(action("noop"))
    require(prefix.endswith(s("action")) and suffix.startswith(s("id")), "action boundaries")
    names = {}
    inputs = (HERE / "action-inputs.tsv").read_text().splitlines()
    require(inputs[0] == "tag\tinput", "corpus header")
    rows = ["tag\tindex\tresident\tarm\tencoded"]
    for number, line in enumerate(inputs[1:], 1):
        tag, raw = line.split("\t")
        try:
            value, result = replay(reader, 41, queue(H(raw)))
            require(value.startswith(prefix) and value.endswith(suffix), "unrelated row changed")
            encoded = value[len(prefix):-len(suffix)]
            require(encoded[1:].startswith(s("type") + s(tag)), "tag changed")
            resident, index = resident_tag(result)
            require(names.setdefault(index, tag) == tag, "multiple tags at one index")
        except Exception as exc:
            raise RuntimeError(f"case {number} {tag}") from exc
        rows.append(f"{tag}\t{index}\t{resident:#x}\t{destinations[index]:#x}\t{encoded.hex()}")
    require(set(names) == set(range(92)) and len(set(names.values())) == 92, "action coverage")
    print(len(rows) - 1, "action payloads across 92 distinct outer tags")
    return ("\n".join(rows) + "\n").encode()


def controls(files):
    q = files["populated-41.rmp"]
    p = files["populated-53.rmp"]
    empty = files["alternate-53.rmp"]

    def queued(act):
        return files["alternate-41.rmp"].replace(action("noop"), act)

    def change(data, old, new):
        require(data.count(old) == 1, f"control not unique {old!r}")
        return data.replace(old, new)

    for key, slot, raw in (
        ("invalid-priority", 41, queued(action("order", orders=EMPTY, grouping=record(p=H("ce05f5e101"))))),
        ("zero-leverage", 41, queued(action("updateLeverage", asset=ONE, isCross=FALSE, leverage=ZERO))),
        ("spot-decimals-overflow", 41, queued(action("spotDeploy", registerToken=record(
            name=s("Z"), szDecimals=H("cd0100"), weiDecimals=ONE)))),
        ("profile-binary-ip", 41, queued(action("CValidatorAction", changeProfile=record(
            node_ip=record(Ip=H("9401020304")), name=NIL, description=NIL, unjailed=TRUE,
            disable_delegations=FALSE, commission_bps=ONE, signer=user(3))))),
        ("profile-bad-ip", 41, queued(action("CValidatorAction", changeProfile=record(
            node_ip=record(Ip=s("001.002.003.004")), name=NIL, description=NIL, unjailed=TRUE,
            disable_delegations=FALSE, commission_bps=ONE, signer=user(3))))),
        ("queue-cut", 41, q[:-1]),
        ("pt-cut", 53, p[:-1]),
        ("missing-actions", 41, H("80")),
        ("no-broadcaster", 41, change(q, s("Broadcaster"), s("broadcastEr"))),
        ("short-evm", 41, change(q, EVMBYTES, H("c41f") + bytes(range(31)))),
        ("bad-expiry", 41, change(q, s("expires_after") + NIL, s("expires_after") + H("ff"))),
        ("bad-action", 41, change(q, s("cancel"), s("Cancel"))),
        ("asset-overflow", 41, change(q, s("a") + H("05"), s("a") + U32_OVER)),
        ("duplicate-clock", 41, change(q, EPOCH + EMPTY, T + EMPTY)),
        ("duplicate-paid-user", 53, change(empty, s("0x" + "02" * 20), s("0x" + "03" * 20))),
        ("invalid-ip", 53, change(p, H("94ccc00002ccff"), H("94cd01000002ccff"))),
        ("invalid-ip-tag", 53, change(p, s("cw") + H("81") + s("Ip"), s("cw") + H("81") + s("ip"))),
        ("negative-d", 53, change(p, s("d") + H("cb8000000000000000"), s("d") + H("ff"))),
        ("negative-b", 53, change(p, s("b") + H("cb4010000000000000"), s("b") + H("ff"))),
        ("infinite-A", 53, change(p, s("A") + H("cb4014000000000000"), s("A") + H("cb7ff0000000000000"))),
        ("negative-u", 53, change(p, s("u") + TWO, s("u") + H("ff"))),
        ("signed-C-overflow", 53, change(p, s("C") + H("ff"), s("C") + H("cf8000000000000000"))),
        ("zero-ratio", 53, change(p, s("initial_gas_to_last_auction_gas_ratio") + H("0a"),
                                  s("initial_gas_to_last_auction_gas_ratio") + ZERO)),
    ):
        yield "rejected", key, slot, raw
    for key, slot, raw in (
        ("nonminimal-count", 41, change(q, s("n_total_delayed_actions") + TWO,
                                         s("n_total_delayed_actions") + H("cc02"))),
        ("explicit-false", 41, change(q, s("f") + TRUE, s("f") + FALSE)),
        ("clock-map-order", 41, delayer(d([(T, EMPTY), (EPOCH, EMPTY)]))),
        ("pt-alias", 53, change(p, s("mdb"), s("gp"))),
        ("sparse-zero", 53, change(empty, H("80") + H("92") + s("0x" + "02" * 20),
                                     record(w=ZERO) + H("92") + s("0x" + "02" * 20))),
        ("nonminimal-signed", 53, change(p, s("C") + H("ff"), s("C") + H("d0ff"))),
        ("nonminimal-gm", 53, change(empty, s("gm") + TWO, s("gm") + H("ce00000002"))),
    ):
        yield "normalized", key, slot, raw
    yield "outside", "unimplemented-vote", 41, queue(action("VoteGlobalAction", d=s("x")))
    yield "outside", "local-fraction-limit", 41, queue(action(
        "order", orders=a([record(a=ONE, b=FALSE, p=s("123456789.12345678"), s=s("1"),
                            r=TRUE, t=record(limit=record(tif=s("Gtc"))))]), grouping=s("na")))
    high = delayed(action("scheduleCancel"), identifier=a([U64_MAX, U64_MAX]), expires=U64_MAX)
    yield "extra", "high-counts", 41, delayer(
        v.pair(T, a([high])), v.pair(user(3), U64_MAX), tail=U64_MAX * 2 + ZERO)
    yield "extra", "empty-maps", 41, delayer(tail=H("0000cb7ff8000000000001"))
    yield "extra", "empty-auctions", 53, priority(auctions=EMPTY, params=H("9100"),
                                                    rate=H("960000cb8000000000000000c0c2c0"), mdb=ZERO)
    yield "extra", "signed-boundaries", 53, priority(paid=v.pairs([
        (user(1), H("940000e0d0df")), (user(2), H("940000d080d1ff7f")),
        (user(3), H("940000d18000d2ffff7fff")), (user(4), H("940000d280000000d3ffffffff7fffffff")),
        (user(5), H("9400007fcc80")),
    ]))


def check_controls(reader, files):
    rows = ["kind\tname\tslot\tinput\tencoded\tresult\tremaining"]
    for kind, name, slot, raw in controls(files):
        try:
            if kind == "rejected":
                r = read(reader, slot, raw, False)
                encoded = "-"
                result = f"{r.status}-{r.error[0]}"
                left = r.left
            else:
                value, r = replay(reader, slot, raw)
                if kind == "normalized":
                    require(value != raw, "mutation unexpectedly canonical")
                encoded = value.hex()
                result, left = r.status, r.left
            rows.append(f"{kind}\t{name}\t{slot}\t{raw.hex()}\t{encoded}\t{result}\t{left}")
        except Exception as exc:
            raise RuntimeError(name) from exc
    print(len(rows) - 1, "controls and additional vectors")
    return ("\n".join(rows) + "\n").encode()


def main():
    image = X.load_image()
    print("RE-009 #3923 Linux x86-64 node #115", X.SHA256)
    static_checks(image)
    reader = make_reader(image)
    files = {}
    rows = ["fixture\tscope\tindex\tkey\tinput\tencoded\trefused"]
    for name, slot, raw in samples():
        value, _ = replay(reader, slot, raw)
        require(value != raw, "expected alternate spelling")
        bad = TRUE if name == "populated" else NIL
        read(reader, slot, bad, False)
        files[f"{name}-{slot}.rmp"] = value
        key = v.EXCHANGE[slot]["key"]
        rows.append(f"{name}\texchange\t{slot}\t{key}\t{raw.hex()}\t{value.hex()}\t{bad.hex()}")
        print(name, slot, len(raw), "->", len(value), hashlib.sha256(value).hexdigest())
    files["replay.tsv"] = ("\n".join(rows) + "\n").encode()
    files["actions.tsv"] = check_actions(reader, files["alternate-41.rmp"])
    files["controls.tsv"] = check_controls(reader, files)
    for name, data in files.items():
        path = HERE / name
        if "--write" in sys.argv:
            path.write_bytes(data)
        require(path.read_bytes() == data, f"{name} differs")
    print("two named layouts and two passes per value verified")


if __name__ == "__main__":
    main()

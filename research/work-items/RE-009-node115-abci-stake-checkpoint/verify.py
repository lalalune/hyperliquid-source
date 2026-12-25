"""Static Linux x86-64 #115 Exchange staking visitor and named writer replay."""

import hashlib
import importlib.util
import struct
import sys
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
CORE = HERE.parent / "RE-009-node115-abci-typed-checkpoint" / "verify.py"
spec = importlib.util.spec_from_file_location("checkpoint_core", CORE)
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)
X, require = v.X, v.require
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

# Exchange jump table arm, direct call, reader, final local, copied bytes, writer.
FIELDS = {
    9: (0x2FD8436, 0x2FD8459, 0x31CF310, 0x1E60, 0x80, 0x5678250),
    10: (0x2FD8DC5, 0x2FD8DE0, 0x31DB850, 0x4670, 0x360, 0x56751E0),
}
LAYOUTS = {"compact": (0x5480950, 0x3F08, 0xD88), "expanded": (0x5481900, 0x4A78, 0x18F8)}
NAMES = {
    9: "epoch_states active_epoch cur_epoch_state cur_epoch epoch_duration_seconds allowed_validators".split(),
    10: (
        "stakes allowed_validators allow_all_validators broadcasters validator_to_profile delegations "
        "proposals stakes_decay_bucket_guard jailed_signers jvt jail_until signer_to_last_manual_unjail_time "
        "retired_signers native_token_reserve stage_reward_bucket_guard validator_to_staged_rewards "
        "distribute_reward_bucket_guard user_states pending_withdrawals self_delegation_requirement "
        "disabled_validators disabled_node_ips validator_to_state lsc gms vms"
    ).split(),
}
H, a, d, s, u, pair, pairs = v.H, v.a, v.d, v.s, v.u, v.pair, v.pairs
EMPTY, ZERO, ONE, MAX, NIL = H("90"), H("00"), H("01"), H("cfffffffffffffffff"), v.NIL
EPOCH, TIME = s("1970-01-01T00:00:00"), v.T


def wide(i):
    return H("c420") + bytes([i]) * 32


def staking(alt):
    if alt:
        return a([EMPTY, ZERO, a([EMPTY, EPOCH]), MAX, ONE, EMPTY])
    validator = a([pairs([(u(7), MAX), (u(1), ZERO)]), u(8), u(6)])
    current = a([pairs([(wide(0xCE), validator), (wide(0), a([EMPTY, u(1), u(2)]))]), TIME])
    history = pairs([(H("cd0100"), a([pair(wide(3), validator), TIME])), (ONE, a([EMPTY, EPOCH]))])
    return a([history, H("cc01"), current, H("cd0101"), MAX, a([wide(0xCE), wide(0)])])


def proposal(category, choice, weight):
    return a([
        s("title"), s("text"), TIME, pair(u(12), a([s(choice), weight])),
        u(13), H("cc80"), s(category),
    ])


def consensus(alt):
    # All 26 positions are present. The actual field names, fixed-map counts,
    # omitted defaults and serialized rows come from the two target writers.
    keyset = a([u(5), u(3)])
    if alt:
        stakes = a([a([ZERO, EMPTY]), a([NIL, EMPTY, EMPTY]), ONE, ZERO, ZERO])
        proposals = pairs([
            (wide(4), proposal("accelerated", "abstain", MAX)),
            (wide(2), proposal("constitutional", "no", ZERO)),
        ])
        fields = [
            stakes, EMPTY, H("c2"), EMPTY, EMPTY, a([EMPTY, EMPTY]), proposals, H("920001"),
            a([a([ZERO, EMPTY]), EMPTY, MAX, ZERO, ZERO]),
            a([s(""), EMPTY, pair(u(2), a([s("N"), EMPTY]))]),
            EMPTY, EMPTY, EMPTY, NIL, H("920201"), EMPTY, H("920301"),
            pairs([(u(9), a([ZERO, NIL])), (u(7), a([ZERO, EPOCH])), (u(8), a([MAX, NIL]))]),
            a([EMPTY, EMPTY]), MAX, EMPTY, EMPTY, EMPTY, EPOCH,
            H("cb8000000000000000"), H("cb0000000000000001"),
        ]
    else:
        active = a([H("ccff"), pairs([(u(8), H("920304")), (u(4), a([MAX, ZERO]))]), keyset])
        previous = a([ZERO, EMPTY, EMPTY])
        stakes = a([a([ONE, pair(H("02"), previous)]), active, H("04"), H("05"), H("06")])
        ip = d([(s("Ip"), H("94ccc0000211"))])
        ip2 = d([(s("Ip"), H("94ccc6336401"))])
        profile = a([ip, s("node"), s("description"), H("c3"), MAX, u(3)])
        delegations = a([
            pair(u(2), pair(u(3), a([TIME, H("ce00010000")]))),
            pair(u(3), a([H("0a"), pair(u(2), H("93080706"))])),
        ])
        proposals = pairs([
            (wide(11), proposal("electoral", "yes", H("09"))),
            (wide(6), proposal("ecosystem", "no", H("08"))),
        ])
        jailed = a([a([H("08"), pair(H("09"), keyset)]), a([u(1)]), H("02"), H("03"), H("04")])
        voters = a([pairs([(u(8), TIME), (u(4), EPOCH)]), EMPTY])
        votes = pair(u(2), a([d([(s("Q"), NIL)]), pair(NIL, voters)]))
        queue = pairs([(TIME, a([a([u(6), H("08")]), a([u(2), H("07")])])), (EPOCH, EMPTY)])
        fields = [
            stakes, keyset, H("c3"), a([u(9)]), pair(u(1), profile), delegations,
            proposals, H("920203"), jailed, a([s("jail"), EMPTY, votes]),
            pair(u(4), TIME), pair(u(2), EPOCH), pair(u(7), a([u(2), MAX])),
            H("cd0100"), H("920405"), pair(u(3), H("7f")), H("920607"),
            pair(u(1), a([H("0b"), TIME])), a([queue, pair(u(2), a([MAX, ONE]))]),
            ZERO, a([u(3)]), a([ip2, ip]), pair(u(6), a([EPOCH, TIME, H("c2")])),
            TIME, H("ca3f800000"), H("cb4008000000000000"),
        ]
    require(len(fields) == 26, "CStaking arity")
    return H("dc001a") + b"".join(fields)


def operands(image):
    rows = ["slot\tmeaning\tva\tfile_offset\tbytes"]

    def take(label, addr, size):
        at = image.offset(addr)
        raw = image.blob[at : at + size]
        rows.append(f"{slot}\t{label}\t{addr:#x}\t{at:#x}\t{raw.hex()}")
        return raw

    def direct(label, caller, addr, target):
        require(image.fde(addr)[0] == caller, label)
        raw = take(label, addr, 5)
        require(raw[0] == 0xE8 and addr + 5 + struct.unpack("<i", raw[1:])[0] == target, label)
        image.exact_fde(target)

    for slot, (arm, call, reader, dest, size, writer) in FIELDS.items():
        row = v.EXCHANGE[slot]
        jump = take("dispatch", 0x655820 + 4 * slot, 4)
        require(0x655820 + struct.unpack("<i", jump)[0] == arm, "dispatch")
        require(take("scratch", call - 13, 13) == H("488dbc24380b00004c89ee31d2"), "scratch +0xb38")
        direct("reader", 0x2FD7260, call, reader)
        end = 0x2FD8570 if slot == 9 else 0x2FD8E89
        take(f"arm stores {size:#x} bytes at +{dest:#x}", call + 5, end - call - 5)
        for layout, group in LAYOUTS.items():
            info = row[layout]
            require(v.offset(image, row, layout) == group[slot - 8], f"{layout} source")
            for va, raw in info["source_args"]:
                require(take(layout + " source", int(va, 16), len(H(raw))) == H(raw), layout)
            direct(layout + " writer", group[0], int(info["value_call"][0], 16), writer)
        key = row["key"].encode()
        require(take("key", 0x929602 if slot == 9 else 0x929609, len(key)) == key, "writer key")
        if slot == 10:
            require(take("map16 count", 0x5675232, 5) == H("ba1a000000"), "26 fields")
            require(take("profile key", 0x9293D2, 20) == b"validator_to_profile", "profile key")
            require(take("profile source +0xd0", 0x56753CE, 7) == H("498db7d0000000"), "profile source")
            direct("profile table", writer, 0x56753DB, 0x4DA9F80)
            require(image.exact_fde(0x4DA9F80)[1] == 0x4DAA05B, "profile iterator FDE")
            for pc in (0x4DA9FF3, 0x4DA9FFA, 0x4DAA001):
                require(take("profile stride", pc, 4)[-1] == 0x70, "profile stride")
            direct("profile collector", 0x4DA9F80, 0x4DAA04D, 0x52BE510)
            direct("profile key writer", 0x52BE510, 0x52BE7F5, 0x531FE80)
            direct("profile value writer", 0x52BE510, 0x52BE8BA, 0x51A94E0)
    return ("\n".join(rows) + "\n").encode()


def read(reader, slot, data):
    # The inherited harness places its map access object 4096 bytes after the key.
    require(len(s(v.EXCHANGE[slot]["key"])) + len(data) <= 4096, "reader input overlap")
    result = v.read(reader, "exchange", slot, data)
    arm, call, target = FIELDS[slot][:3]
    require(result.arm == arm and (call, target) in result.calls, f"slot {slot} dispatch")
    return result


def regenerate(reader, slot, result):
    _, _, _, dest, size, writer = FIELDS[slot]
    require(result.status == "accepted", f"slot {slot} status {result.status}")
    at = result.frame
    memory = result.m.memory
    material = memory.bytes_at(at + dest, size)
    require(material == memory.bytes_at(at + 0xB38, size), f"slot {slot} scratch copy")
    require(result.m.heap.next < X.HEAP_BASE + 0x170000, "writer heap overlap")
    key = ("exchange", slot)
    outputs = []
    for layout in LAYOUTS:
        trace = []
        frame = v.write_frame(reader, {key: material}, memory, layout, trace)
        rows = [r for r in trace if (r["scope"], r["index"]) == key]
        require(len(rows) == 1 and rows[0]["target"] == hex(writer), layout + " writer")
        row = rows[0]
        begin, end = row["begin"], row["end"]
        key_bytes = s(v.EXCHANGE[slot]["key"])
        require(frame[begin - len(key_bytes) : begin] == key_bytes, "key boundary")
        outputs.append(frame[begin:end])
    require(outputs[0] and outputs[0] == outputs[1], "compact and expanded disagree")
    return outputs[0]


def profile_replay(reader, result, profiles):
    """Observe the two real key and value arguments without changing any instruction."""
    mem = result.m.memory
    table = result.frame + FIELDS[10][3] + 0xD0
    capacity, first, head, count = struct.unpack("<4Q", mem.bytes_at(table, 32))
    require((capacity, head, count) == (2, 0, 2), "two profile rows")
    visits = []

    class Watch(X.Machine):
        def step(self, row):
            if row.va == 0x56753DB:
                visits.append(("table", self.regs[X.RSI] - v.BASE))
            if row.va == 0x52BE7F5:
                visits.append(("key", self.regs[X.RDX] - first))
            if row.va == 0x52BE8BA:
                visits.append(("profile", self.regs[X.RSI] - first))
            return super().step(row)

    with patch.object(X, "Machine", Watch):
        raw = regenerate(reader, 10, result)
    for layout, (_, _, offset) in LAYOUTS.items():
        require(visits.pop(0) == ("table", offset + 0xD0), layout + " profile table")
        for index in range(2):
            key, value = visits.pop(0), visits.pop(0)
            require(key == ("key", index * 0x70) and value == ("profile", key[1] + 24), "row arguments")
            row = mem.bytes_at(first + key[1], 0x70)
            # These are the exact member bytes. Exclude allocator addresses and padding.
            fee, ip, signer, disabled = struct.unpack_from("<Q4s20sB", row, 72)
            require(row[:20] == bytes([index]) * 20 and signer == bytes([4 - index]) * 20, "addresses")
            require(fee == (254, 2**64 - 1)[index] and disabled == index, "profile scalars")
            require(ip == (H("c6336401"), H("c0000211"))[index], "profile IPv4")
            profiles.append("\t".join(map(str, [
                layout, index, hex(key[1]), hex(value[1]), row[:20].hex(), fee, ip.hex(), signer.hex(), disabled
            ])))
    require(not visits, "extra profile visits")
    return raw


def named_calls(image, slot, result, encoded):
    # Report the named-reader calls in encounter order. The non-nil populated
    # case exercises one helper per field. Omit only key parsing and libc copies.
    start = 0x31CF310 if slot == 9 else 0x2FB0A00
    lo, hi = image.exact_fde(start)
    calls = [(pc, t) for pc, t in result.calls if lo <= pc < hi and t not in (0x16815E0, 0x3BD5600)
             and t < 0x10000000]
    require(len(calls) == len(NAMES[slot]), "named reader count")
    # The same key bytes must occur in the emitted record in this order.
    pos = 0
    for name, (pc, target) in zip(NAMES[slot], calls, strict=True):
        pos = encoded.index(s(name), pos) + len(s(name))
        image.exact_fde(target)
        offset = image.offset(pc)
        insn = X.decode(lambda va, n: image.blob[image.offset(va) : image.offset(va) + n], pc)
        yield f"{slot}\t{name}\t{pc:#x}\t{target:#x}\t{image.blob[offset:offset + insn.next - pc].hex()}"


def controls(slot, alt):
    """Each replacement is relative to a canonical writer output, at a unique byte string."""
    if alt:
        width = 32 if slot == 9 else 20
        users = H("dc0010") + b"".join(s("0x" + f"{i:02x}" * width) for i in range(16))
        yield "array16", "changed", s("allowed_validators") + EMPTY, s("allowed_validators") + users
    if slot == 9 and not alt:
        yield "other-active-epoch", "changed", s("active_epoch") + ONE, s("active_epoch") + H("7f")
        yield "duration-zero", "error", s("epoch_duration_seconds") + MAX, s("epoch_duration_seconds") + ZERO
        yield "validator-width", "error", s("allowed_validators") + H("92") + s("0x" + "00" * 32), (
            s("allowed_validators") + H("92") + s("0x" + "00" * 20)
        )
        zero, high = s("0x" + "00" * 32), s("0x" + "ce" * 32)
        yield "descending-set", "normalize", H("92") + zero + high, H("92") + high + zero
    elif slot == 9:
        yield "wide-zero", "normalize", s("active_epoch") + ZERO, s("active_epoch") + H("cc00")
        yield "extra", "trailing", s("allowed_validators") + EMPTY, s("allowed_validators") + EMPTY + ZERO
        yield "truncated", "error", s("allowed_validators") + EMPTY, s("allowed_validators")
    elif not alt:
        profile = d([
            (s("node_ip"), d([(s("Ip"), H("94ccc6336401"))])),
            (s("name"), s("other")), (s("description"), s("two")),
            (s("delegations_disabled"), H("c2")), (s("commission_bps"), H("ccfe")),
            (s("signer"), s("0x" + "04" * 20)),
        ])
        table = s("validator_to_profile")
        for i, label in enumerate(("two-profiles", "duplicate-profile")):
            row = a([s("0x" + f"{i:02x}" * 20), profile])
            yield label, "error" if i else "changed", table + H("91"), table + H("92") + row
        yield "other-profile", "changed", s("name") + s("node"), s("name") + s("peer")
        yield "other-jail-quorum", "changed", s("qst") + H("81a151c0"), s("qst") + s("N")
        yield "duplicate-time", "error", s("queue") + H("9292") + EPOCH + H("9092") + TIME, (
            s("queue") + H("9292") + TIME + H("9092") + TIME
        )
        for label, before, after in (
            ("zero-stakes-period", s("period") + H("04"), s("period") + ZERO),
            ("zero-jail-period", s("period") + H("02"), s("period") + ZERO),
            ("bad-flag", s("allow_all_validators") + H("c3"), s("allow_all_validators") + ONE),
            ("bad-choice", s("choice") + s("yes"), s("choice") + s("Yes")),
            ("bad-category", s("category") + s("electoral"), s("category") + s("other")),
            ("bad-quorum", s("qst") + H("81a151c0"), s("qst") + H("81a15101")),
            ("hsc-row", s("hsc") + EMPTY, s("hsc") + H("9101")),
            ("hvs-row", s("hvs") + EMPTY, s("hvs") + pair(s("0x" + "01" * 20), TIME)),
            ("bad-ip-octet", s("Ip") + H("94ccc6336401"), s("Ip") + H("94cd0100336401")),
            ("negative-duration", s("gms") + H("cb3ff0000000000000"), s("gms") + H("cbbff0000000000000")),
            ("infinite-duration", s("vms") + H("cb4008000000000000"), s("vms") + H("cb7ff0000000000000")),
        ):
            yield label, "error", before, after
        yield "map32", "normalize", H("de001a"), H("df0000001a")
    else:
        yield "nil-hv", "error", s("hv") + EMPTY, s("hv") + NIL
        yield "nan", "error", s("vms") + H("cb0000000000000001"), s("vms") + H("cb7ff8000000000000")
        yield "explicit-zero", "normalize", s("0x" + "09" * 20) + H("80"), s("0x" + "09" * 20) + H("81a16200")


def main():
    require(len(sys.argv) == 1 or sys.argv[1:] == ["--write"], "usage: verify.py [--write]")
    image = X.load_image()
    require(X.SHA256 == SHA, "Linux node #115")
    v.check_fields(image)
    v.trackers._psllq(image)
    v.thread_state(image)
    v.emulate.READERS.update({i: f[2] for i, f in FIELDS.items()})
    reader = v.maps.Reader(image)
    print("RE-009-node115-abci-stake-checkpoint Linux x86-64 #115", SHA)
    files = {"operands.tsv": operands(image)}
    replay = ["fixture\tscope\tindex\tkey\tinput\tencoded\trefused"]
    calls = ["slot\tkey\tcall\ttarget\tbytes"]
    profiles = ["layout\tindex\tkey_offset\tvalue_offset\tvalidator\tcommission_bps\tip\tsigner\tdisabled"]
    tests = ["fixture\tslot\tcase\tresult\toffset\tbefore\tafter\tleft\terror_tag"]
    for alt, name in ((False, "populated"), (True, "alternate")):
        for slot, raw in ((9, staking(alt)), (10, consensus(alt))):
            r = read(reader, slot, raw)
            require(not r.left, f"{name} {slot} unread input")
            encoded = regenerate(reader, slot, r)
            back = read(reader, slot, encoded)
            require(not back.left and regenerate(reader, slot, back) == encoded, "writer replay")
            if not alt:
                calls.extend(named_calls(image, slot, back, encoded))
            bad = H("c3")
            refusal = read(reader, slot, bad)
            require(refusal.status == "returned" and refusal.error is not None, "bad marker")
            key = v.EXCHANGE[slot]["key"]
            files[f"{name}-{slot}.rmp"] = encoded
            replay.append("\t".join([name, "exchange", str(slot), key, raw.hex(), encoded.hex(), bad.hex()]))
            print(name, slot, key, "input", len(raw), "encoded", len(encoded), hashlib.sha256(encoded).hexdigest())
            for label, expected, before, after in controls(slot, alt):
                require(encoded.count(before) == 1, f"ambiguous control {label}")
                offset = encoded.index(before)
                changed = encoded.replace(before, after, 1)
                result = read(reader, slot, changed)
                if expected == "error":
                    require(result.status == "returned" and result.error is not None, f"{label} {result.status}")
                    tag = result.error[0]
                else:
                    require(result.left == int(expected == "trailing"), label)
                    wanted = changed if expected == "changed" else encoded
                    replayed = (profile_replay(reader, result, profiles) if label == "two-profiles"
                                else regenerate(reader, slot, result))
                    require(changed != encoded and replayed == wanted, label)
                    tag = "-"
                tests.append("\t".join(map(str, [
                    name, slot, label, expected, offset, before.hex(), after.hex(), result.left, tag
                ])))
                print(" ", label, expected, "left", result.left, "tag", tag)
    require(len(profiles) == 5, "profile witness count")
    for path, rows in (
        ("replay.tsv", replay), ("calls.tsv", calls), ("controls.tsv", tests), ("profiles.tsv", profiles)
    ):
        files[path] = ("\n".join(rows) + "\n").encode()
    for path, data in files.items():
        if "--write" in sys.argv:
            (HERE / path).write_bytes(data)
        require((HERE / path).read_bytes() == data, path + " differs")
    print("4 values read, emitted by both layouts, reread and emitted by both layouts again")
    print(len(calls) - 1, "named calls,", len(tests) - 1, "controls, 4 wrong-type refusals")


if __name__ == "__main__":
    main()

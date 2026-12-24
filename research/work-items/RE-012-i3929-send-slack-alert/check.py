#!/usr/bin/env python3
"""Check the node #115 bytes behind the send-slack-alert README. Static: the target is only read."""
import hashlib
import pathlib
import struct
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402

SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

# Command dispatch table 0x60411c (RE-012-node115-cli-command-target-table): index 8.
TABLE = 0x60411C
CASES = {8: 0x2AE5CB5}

# Instruction bytes. A RIP-relative or direct-call operand is named by the address it reaches;
# the operand is the last four bytes of the instruction.
CODE = {
    # Every command: crit-msg configure with the parsed chain byte and role "hl-node".
    0x2AE44C8: ("8bbba0000000", None, "chain byte from +0xa0 into edi"),
    0x2AE4574: ("488d35", 0x605CCD, "role literal"),
    0x2AE457B: ("ba07000000", None, "role length 7"),
    0x2AE4580: ("ff15", 0x64E0B38, "crit-msg configure"),
    # The send-slack-alert case.
    0x2AE5CDF: ("48c78424d000000000000000", None, "options qword 0"),
    0x2AE5CEB: ("c78424e000000000000000", None, "options dword 0"),
    0x2AE5CF6: ("66c78424e40000000000", None, "options word 0"),
    0x2AE5D11: ("488d05", 0x44E6FA, "template testing alert"),
    0x2AE5D34: ("488d05", 0x2600610, "LimitedDisplay adapter"),
    0x2AE5D43: ("488d35", 0x43B857, "outer template {}"),
    0x2AE5D4A: ("488d0d", 0x6447D40, "location hl_node.rs:242:13"),
    0x2AE5D61: ("ff15", 0x64E0B18, "critical-message sink"),
    0x2AE5D67: ("48b80000000000001440", None, "sleep seconds 5.0"),
    0x2AE5D8E: ("e8", 0x2A90A50, "poll the sleep"),
    # Sink: zeroed options go straight to the worker; i64::MIN returns.
    0x150B47E: ("4885f6", None, "options word 0 tested"),
    0x150B481: ("0f84", 0x150B72C, "zero: to the worker block"),
    0x150B81C: ("e8", 0x154BEC0, "lock worker"),
    0x150B82C: ("48f7d9", None, "negate the result word"),
    0x150B82F: ("0f80", 0x150B91B, "i64::MIN: return"),
    # Handler: message strings, then the unconfigured exit.
    0x1509DCA: ("48c744247001000000", None, "empty str pointer"),
    0x1509DD3: ("48c744247800000000", None, "empty str length"),
    0x1509E17: ("488d35", 0x4399BA, "template label"),
    0x1509E7D: ("488d35", 0x431560, "template time space"),
    0x150A405: ("4180bc249101000000", None, "state +0x191 tested"),
    0x150A40E: ("0f85", 0x150ABFF, "set: the crash path"),
    0x150A414: ("4180bc249001000000", None, "state +0x190 tested"),
    0x150A41D: ("0f84", 0x150A8DE, "clear: the unconfigured exit"),
    0x150A8EB: ("0f85", 0x150AB5D, "build mode not forced: force it"),
    0x150AB9D: ("e9", 0x150A8F1, "then rejoin"),
    0x150A8F1: ("48b80000000000000080", None, "i64::MIN"),
    0x150A8FB: ("49894500", None, "stored as the result word"),
    0x150A56B: ("488d3d", 0x43AAA0, "configured: alerting line template"),
    0x150A577: ("ff15", 0x64E0AE8, "configured: _print"),
    0x150A75B: ("488d3d", 0x4399C8, "second gate: swallowed line template"),
    0x150A767: ("ff15", 0x64E0AE8, "second gate: _print"),
    # State initializer: both trackers, the default label and both flags cleared.
    0x150C02B: ("488d35", 0x63FC1B8, "crit_msg_ignore location"),
    0x150C035: ("e8", 0x154A360, "crit_msg_ignore tracker"),
    0x150C03A: ("488d35", 0x63FC1D0, "bug_alert_ack location"),
    0x150C046: ("e8", 0x1549E20, "bug_alert_ack tracker"),
    0x150C05F: ("0f1005", 0x465B7C, "default label"),
    0x150C0FC: ("66c783900100000000", None, "flags +0x190/+0x191 cleared"),
    # Tracker constructors: a non-regular path calls the default writer (rsi/rdx path, rcx Location).
    0x1549EC0: ("ff15", 0x64E0950, "bug_alert_ack regular-file test"),
    0x1549F3D: ("e8", 0x1504330, "bug_alert_ack default writer"),
    0x1549F42: ("4885c0", None, "bug_alert_ack writer error tested"),
    0x154A400: ("ff15", 0x64E0950, "crit_msg_ignore regular-file test"),
    0x154A47D: ("e8", 0x1504C10, "crit_msg_ignore default writer"),
    # Writer 0x1504330 (BugAlertAcks).
    0x150435D: ("4883fa09", None, "path length 9"),
    0x1504367: ("48b82f6465762f6e756c", None, "/dev/nul"),
    0x1504379: ("4883f16c", None, "l"),
    0x150441C: ("31c0", None, "/dev/null: Ok, nothing written"),
    0x15043B0: ("ff15", 0x64E0938, "file name component"),
    0x15044A8: ("488d15", 0x4659E5, "extension rmp"),
    0x15044AF: ("b903000000", None, "rmp length 3"),
    0x15044B4: ("e8", 0x159FCA0, "case-insensitive compare"),
    0x15044FC: ("488d15", 0x4659CB, "name BugAlertAcks"),
    0x1504503: ("4889e7", None, "rmp result"),
    0x150450E: ("b90c000000", None, "name length 12"),
    0x1504516: ("e8", 0x159A170, "MessagePack serializer"),
    0x1504545: ("bf80000000", None, "JSON buffer 0x80"),
    0x1504579: ("488d05", 0x465863, "pretty indent"),
    0x1504585: ("48c744241002000000", None, "indent length 2"),
    0x15045A2: ("e8", 0x159B130, "pretty JSON serializer"),
    0x1504660: ("c7442440ff010000", None, "mkdir mode 0o777"),
    0x1504668: ("c644244401", None, "recursive"),
    0x1504678: ("ff15", 0x64E0940, "create_dir_all"),
    0x1504689: ("e8", 0x1500B90, "ensure_dirs error"),
    0x15046A6: ("ff15", 0x64E09E8, "write_bytes_to_file"),
    0x1504708: ("e8", 0x1505980, "JSON error"),
    0x1504749: ("e8", 0x15058C0, "MessagePack error"),
    # Writer 0x1504c10 (CritMsgIgnores): the same body with its own name and serializers.
    0x1504C3D: ("4883fa09", None, "path length 9"),
    0x1504C47: ("48b82f6465762f6e756c", None, "/dev/nul"),
    0x1504C59: ("4883f16c", None, "l"),
    0x1504D88: ("488d15", 0x4659E5, "extension rmp"),
    0x1504D94: ("e8", 0x159FCA0, "case-insensitive compare"),
    0x1504DDC: ("488d15", 0x4659D7, "name CritMsgIgnores"),
    0x1504DF6: ("e8", 0x1599DC0, "MessagePack serializer"),
    0x1504E25: ("bf80000000", None, "JSON buffer 0x80"),
    0x1504E59: ("488d05", 0x465863, "pretty indent"),
    0x1504E82: ("e8", 0x159ACD0, "pretty JSON serializer"),
    0x1504F40: ("c7442440ff010000", None, "mkdir mode 0o777"),
    0x1504F69: ("e8", 0x1500B90, "ensure_dirs error"),
    0x1504F86: ("ff15", 0x64E09E8, "write_bytes_to_file"),
}

DATA = {
    0x605CCD: b"hl-node",
    0x44E6FA: b"\x0ftesting alert: \xc0\x00",
    0x4399BA: b"\xc0\x06label=\xc0\x02: \xc0\x00",
    0x431560: b"\xc0\xc0\x01 \xc0\x00",
    0x43B857: b"\xc0\x00",
    0x43AAA0: b"\xc0\x0b ERROR >>> \xc0\x04 @@ \xc0\x02\n\n\x00",
    0x4399C8: b"\xc0\x0b ERROR >>> \xc0\x04 @@ \xc0\x17 @@ [n_logs_swallowed: \xc0\x03]\n",
    0x440E4F: b"\x1eAlerting if slack configured: \xc0\x01 \xc0\x00",
    0x43EC01: b"\xc0\xc0\x17/file_mod_time_tracker/\xc0\x05.json\x00",
    0x465B7C: b"N/A (non-production)",
    0x436A23: b"node/src/hl_node.rs",
    0x4659CB: b"BugAlertAcksCritMsgIgnoresrmp",
    0x465863: b"  ",
}

# Location records: (line, column) after the 8-byte path pointer and its 8-byte length.
LOCATIONS = {0x6447D40: (242, 13)}

SLOTS = {
    0x64E0B38: 0x150AD00,  # crit-msg configure
    0x64E0B18: 0x150B310,  # critical-message sink
    0x64E0AE8: 0x5C9B830,  # std::io::_print
    0x6447D40: 0x436A23,  # location path
    0x64E0950: 0x1500D20,  # regular-file test
    0x64E0938: 0x5CAB560,  # path components
    0x64E0940: 0x5C8F4C0,  # DirBuilder create
    0x64E09E8: 0x15024A0,  # write_bytes_to_file
}

TABLES = {}

FDES = [0x2AE41E0, 0x150B310, 0x1509B70, 0x150C020, 0x150AD00, 0x154BEC0, 0x1549E20, 0x154A360, 0x1504330, 0x1504C10]


def check(data, at, slots) -> list[str]:
    bad = []
    for index, case in CASES.items():
        if TABLE + struct.unpack_from("<i", data, at(TABLE) + 4 * index)[0] != case:
            bad.append(f"table {TABLE:#x}[{index}] does not reach {case:#x}")
    for address, (want, target, what) in CODE.items():
        want = bytes.fromhex(want)
        o = at(address)
        if bytes(data[o : o + len(want)]) != want:
            bad.append(f"{address:#x} {what}")
        elif target is not None:
            if address + len(want) + 4 + struct.unpack_from("<i", data, o + len(want))[0] != target:
                bad.append(f"{address:#x} {what} does not reach {target:#x}")
    for address, want in DATA.items():
        o = at(address)
        if bytes(data[o : o + len(want)]) != want:
            bad.append(f"data {address:#x}")
    for record, want in LOCATIONS.items():
        size, line, column = struct.unpack_from("<QII", data, at(record) + 8)
        if (size, line, column) != (19, *want):
            bad.append(f"location {record:#x}")
    for slot, target in SLOTS.items():
        if slots.get(slot) != target:
            bad.append(f"slot {slot:#x} is not {target:#x}")
    for (table, index), target in TABLES.items():
        if table + struct.unpack_from("<i", data, at(table) + 4 * index)[0] != target:
            bad.append(f"table {table:#x}[{index}]")
    return bad


def main() -> int:
    image = x86_115.load_image()
    data = image.blob
    if hashlib.sha256(data).hexdigest() != SHA256:
        sys.exit("wrong target")
    at = image.offset
    slots = image.relative()
    for start in FDES:
        image.exact_fde(start)
    if bad := check(data, at, slots):
        sys.exit("\n".join(bad))
    # Each control changes one byte (or one relocation) and must be reported once.
    offsets = [at(TABLE) + 4 * index for index in CASES]
    for address, (want, target, _) in CODE.items():
        offsets.append(at(address) + len(want) // 2 - 1)
        if target is not None:
            offsets.append(at(address) + len(want) // 2)
    offsets += [at(address) + len(want) - 1 for address, want in DATA.items()]
    offsets += [at(record) + 16 for record in LOCATIONS] + [at(record) + 20 for record in LOCATIONS]
    offsets += [at(table) + 4 * index for table, index in TABLES]
    changed = bytearray(data)
    for offset in offsets:
        changed[offset] ^= 1
        if len(check(changed, at, slots)) != 1:
            sys.exit(f"a changed byte at {offset:#x} was not reported once")
        changed[offset] ^= 1
    for slot in SLOTS:
        moved = dict(slots)
        moved[slot] += 1
        if len(check(data, at, moved)) != 1:
            sys.exit(f"a moved slot {slot:#x} was not reported once")
    print(
        f"{len(CASES)} dispatch entry, {len(CODE)} instruction anchors, {len(DATA)} data strings, "
        f"{len(LOCATIONS)} locations, {len(SLOTS)} slots, {len(TABLES)} table entries and "
        f"{len(FDES)} FDE starts match; {len(offsets)} changed bytes and {len(SLOTS)} moved slots "
        f"are each reported once"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

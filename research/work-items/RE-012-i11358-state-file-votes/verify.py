#!/usr/bin/env python3
"""Re-derive how #115 reads the priority tracker and two signature trackers.

Static: the target is only read and interpreted (tools/x86_115.py through the
accounts packet's verify.py), never executed.

1. Authenticate the target, the three field arms of jump table 0x655820, each
   arm's reader call, the inner field names and the error templates.
2. Interpret map reader 0x2fd7260 on {name: value} for every field and every
   value of values(). An accepted value must write exactly the field's frame
   slots; bytes it leaves unread are counted in the row (+left:N). Rows,
   vectors, rings, optional values and texts are read back from the memory the
   reader built; map rows must be strictly ordered by key.
3. The derived rows must equal records.tsv (or --write regenerates it); the
   Rust test src/node115-abci/tests/state_votes.rs reads the same file.
4. Six controls must each be caught.

Added to the harness, besides what the accounts packet adds: more instructions
with an fs prefix (FS), and the register form of movhlps at MOVHLPS, which the
shared interpreter decodes as a load.
"""
import hashlib
import importlib.util
import multiprocessing
import os
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
_spec = importlib.util.spec_from_file_location(
    "accounts_verify", HERE.parent / "RE-012-i11358-state-file-accounts" / "verify.py")
accounts = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(accounts)
trackers, maps, small, emulate, gas, guards = (
    accounts.trackers, accounts.maps, accounts.small, accounts.emulate, accounts.gas, accounts.guards)
x86_115, entries, vectors, h, many, ordered, ring, words = (
    accounts.x86_115, accounts.entries, accounts.vectors, accounts.h, accounts.many, accounts.ordered, accounts.ring, accounts.words)
H, s, fixmap, fixarr, bin20, TIME, SCALARS = maps.H, maps.s, maps.fixmap, maps.fixarr, maps.bin20, maps.TIME, maps.SCALARS
EXTRA, CUSTOM, time = trackers.EXTRA, trackers.CUSTOM, trackers.time

READERS = {53: 0x32E15C0, 56: 0x32FD620, 57: 0x33B2A30}
# index: (name, arm, reader call)
FIELDS = {
    53: ("pt", 0x2FD7B80, 0x2FD7B9B),
    56: ("lhvt", 0x2FD7C6B, 0x2FD7C90),
    57: ("advt", 0x2FD925A, 0x2FD927F),
}
# index: the frame slots the arm writes itself (it copies the rest with memcpy), and where the value starts
WRITES = {
    53: ({0x41E0, 0x41E8, 0x41F8, 0xA80, 0xA90}, 0x41E0),
    56: ({0x2D80, 0x2D88, 0x2D98, 0x6E0, 0x6F0}, 0x2D80),
    57: ({0x2E38, 0x2E40, 0x2E50, 0x700, 0x710}, 0x2E38),
}
NAMES = {
    (0x45A108, 4): "name", (0x7932E9, 1): "l", (0x79362A, 2): "gm", (0x79367B, 1): "i", (0x79367C, 1): "h", (0x793D4B, 12): "bucket_guard",
    (0x793D57, 13): "start_gas_wei", (0x793D64, 11): "end_gas_wei", (0x793D6F, 5): "token",
    (0x793D74, 37): "initial_gas_to_last_auction_gas_ratio", (0x793D99, 7): "min_gas", (0x793E69, 1): "P", (0x7940DA, 1): "w",
    (0x794300, 1): "C", (0x794478, 1): "q", (0x7946AB, 3): "gpa", (0x7946AE, 3): "gpc", (0x7946B1, 3): "pgp", (0x7946B4, 3): "prp",
    (0x7946B7, 3): "mdb", (0x794CCB, 1): "D", (0x794CCC, 1): "A", (0x795EDE, 2): "cw", (0x795EE0, 2): "pw", (0x7963A1, 7): "tracker",
    (0x7963A8, 3): "qrs", (0x7963AB, 21): "highest_quorum_height", (0x7963C0, 3): "htm", (0x7963C3, 3): "adu", (0x796429, 3): "vks",
    (0x79642C, 3): "hvs", (0x7965CA, 3): "qst", (0x7965CD, 3): "vts", (0x7972BD, 3): "hsc",
}
FS = (
    0x46FA0F6, 0x46FA102, 0x46FA106, 0x46FA10F, 0x4709E01, 0x4709E0C, 0x4709E10,
)
MOVHLPS = (0x32E17F0,)
PSLLQ = (0x374E6C8, 0x375B9D8)

emulate.READERS.update(READERS)
small.FIELDS = FIELDS
small.NAMES.update(NAMES)
small.TEMPLATES.update({at: name.encode() for (at, _), name in NAMES.items()})


def _movhlps(image, pc):
    """movhlps xmm0, xmm0"""
    if bytes(image.blob[image.offset(pc):image.offset(pc) + 3]) != H("0f12c0"):
        raise SystemExit("movhlps at %#x" % pc)

    def hook(m, _row):
        m.xmm[0] = (m.xmm[0] >> 64) << 64 | m.xmm[0] >> 64
        return pc + 3
    emulate.base.PC_HOOKS[pc] = hook


def bin32(c):
    return b"\xc4\x20" + bytes([c]) * 32


HEX32 = "ab" * 32
O32 = "01" * 32


def digest_values():
    """Encodings of a 32-byte value."""
    return [s(t).hex() for t in (
        HEX32, "0x" + HEX32, "0X" + HEX32[2:], HEX32.upper(), HEX32[1:], HEX32 + "a", HEX32 + "ab", "0x" + HEX32[1:], "", "0x", "x", "0x0x" + HEX32[4:],
        HEX32[:-1] + "g", "0x" + HEX32[:-1] + "g", " " + HEX32[1:], "0x" + " " * 64, HEX32[:20] + " \t\r\n" + HEX32[24:], "g" * 64, "ab" * 20)] + [
        "c420" + O32, "c50020" + O32, "c41f" + O32[2:], "c421" + O32 + "01", "c400", "c420" + O32[2:], "d920" + "ff" * 32, "d921" + "ff" * 33, "a2fffe",
        "dc0020" + O32, "dc001f" + O32[2:], "dc0021" + O32 + "01", "dc0021" + O32 + "c0", "dc0020" + O32[2:] + "cd0100", "dc0020" + O32[2:] + "ff",
        "dc0020" + O32[2:] + "c0", "dc0020" + O32[2:] + "c1", "dc0020" + O32[2:], "90", "9101", "91c0",
        "c0", "05", "ff", "c2", "ca3f800000", "80", "c1", "d40100", "d8" + "00" + "01" * 16, "c72000" + O32, "c720ff" + O32, "c714" + "00" + "01" * 20]


def word_values():
    """Encodings of a 256-bit number."""
    return [s(t).hex() for t in (
        "0x1", "1", "0", "0x", "", "x", "0x0", "0xabc", "ABC", "0XAB", "0x" + "ab" * 32, "ab" * 32, "0x" + "ab" * 33, "0" * 65, "0x" + "0" * 63 + "1", "0xg", "1g", "g",
        " 1", "1 ", "0x 1", "0x1 2", "a b c", " ", "  ", " \t\r\n", "0x" + " " * 64, "12 34", "123 4", "-1", "1.5", "é")] + [
        "c40105", "c4020102", "c420" + O32, "c421" + O32 + "01", "c400", "c42101", "a2fffe", "a1ff", "d920" + "ff" * 32, "d921" + "ff" * 33,
        "90", "9105", "920105", "9100", "91c0", "91cd0100", "91ff", "dc0020" + O32, "dc0021" + O32 + "01", "9205", "92", "dc0021" + O32 + "c0",
        "c0", "05", "ff", "c2", "ca3f800000", "80", "c1", "d40100", "d40001", "c70300010203", "c702ff0102", "cf0000000000000001", "a5", "d9"]


def renamed(fields, base, aliases):
    """The struct with one name replaced by its second name, with both, and with a near miss."""
    full = list(zip([s(f) for f in fields], base))
    out = []
    for field, alias in aliases.items():
        i = fields.index(field)
        out += [fixmap(full[:i] + [(s(alias), base[i])] + full[i + 1:]), fixmap(full + [(s(alias), base[i])]),
                fixmap(full[:i] + [(s(alias[:-1]), base[i])] + full[i + 1:]), fixmap(full[:i] + [(s(alias + "x"), base[i])] + full[i + 1:])]
    return out


def variant_values(names, payloads):
    """Encodings of an enum: bare variants and one-entry maps with each payload."""
    ids = [s(n) for n in names] + [s(n + "x") for n in names] + [s(names[0].lower()), H("00"), H("01"), H("02"), H("cc01"), H("d001"), H("ff"), H("a0"), H("c0"), H("c2"),
                                                                H("c400"), H("a2fffe"), H("a1ff"), H("c402fffe"), H("90"), H("c1"), H("d40100"), H("d9"), H("ca3f800000"), b""]
    ids += [b"\xc4" + s(n)[:1].replace(s(n)[:1], bytes([len(n)])) + n.encode() for n in names]
    out = ids + [b"\x81" + i + p for i in ids for p in (H("c0"), H(payloads[0]))]
    out += [b"\x81" + H("%02x" % i) + H(p) for i in range(len(names)) for p in payloads]
    out += [H("de0001") + s(names[0]) + H(payloads[0]), H("df00000001") + s(names[-1]) + H("c0"), H("80"), H("de0000"), H("82") + (s(names[-1]) + H("c0")) * 2, H("81"), H("de"),
            H("91") + s(names[-1])]
    return h(out)


def values():
    a, b, c = bin20(1), bin20(2), bin20(3)
    none, empty = H("c0"), H("90")
    times = h(maps.times_values() + SCALARS)
    ints, customs, nums = h(SCALARS + EXTRA), h(SCALARS + EXTRA + CUSTOM), h(SCALARS + EXTRA) + guards.NUMS
    names = [v.hex() for v in maps.value_encodings(19)]
    wei = list(gas.INTS) + h(CUSTOM)

    def pairs(key, odd_keys, v):
        return accounts_pairs(key, odd_keys, v)
    # 53: struct PriorityTracker { gpa, gpc, pgp, prp, mdb }
    auction = [fixarr([H("05"), H("06")]), H("64"), none, H("03"), H("0a"), H("14")]
    lot = fixarr(auction)
    ip = variant_values(("Ip",), ["9401020304", "93010203", "950102030405", "c40401020304", "c403010203", "c405" + "01" * 5, "94cd010001010101", "94ff010101", "940102c004", "940102",
                                  "dc000401020304", "dd0000000401020304", "90", "80", "c0", "05", "a7312e322e332e34", "a401020304", "ce01020304", "d6" + "0001020304", "c1", "", "c404"])
    bids = small.struct_values(("a", "cw", "pw"), [lot, H("81a249709401020304"), H("810094050607cc08")], [h(SCALARS), ip, ip[::3] + ["c0"]])
    bids += [fixarr([v, none, none]) for v in small.struct_values(
        ("bucket_guard", "start_gas_wei", "end_gas_wei", "token", "initial_gas_to_last_auction_gas_ratio", "min_gas"), auction,
        [h(SCALARS + [H("920500"), H("9105"), H("c4020506")]), wei, wei, ints, ints, wei])]
    gpa = [fixarr([v]) for v in bids] + vectors(fixarr([lot, none, none])) + SCALARS + [fixarr([fixarr([lot, none, none]), fixarr([lot, H("810094050607cc08"), none])])]
    paid = small.struct_values(("w", "u", "C", "P"), [H("01"), H("02"), H("03"), H("04")], [wei, customs, wei + ["cf8000000000000000", "91cf8000000000000000"], wei[::3]])
    pgp = [fixarr([fixarr([a, v])]) for v in paid] + pairs(bin20, small.address_values()[::4], fixarr([H("01"), H("02")])) + [
        fixarr([fixarr([b, empty]), fixarr([a, H("80")]), fixarr([c, H("9401020304")])])]
    rate = small.struct_values(("d", "D", "r", "b", "a", "A"), [H("01"), H("02"), H("03"), H("04"), H("c3"), H("05")], [nums, nums[::3], nums[1::3], nums, h(SCALARS), nums[2::3]])
    f53 = small.struct_values(("gpa", "gpc", "pgp", "prp", "mdb"), [none, H("9105"), empty, H("93010203"), H("07")], [
        h(gpa), h(small.struct_values(("gm",), [H("05")], [wei])), h(pgp), h(rate), wei])
    # 56 and 57: struct HashSignatureTracker { tracker: { name, hsc: { q, i }, i }, qrs, highest_quorum_height, htm, adu, h }
    half = H("cb3fe0000000000000")
    sig = [s("0x1"), s("0x0203"), H("1b")]
    signed = fixarr(sig)
    byte = h(SCALARS + EXTRA)
    signature = small.struct_values(("r", "s", "v"), sig, [word_values(), word_values()[::3], byte])
    addressed = [fixarr([fixarr([a, v])]) for v in signature] + entries(bin20, small.address_values()[::4], signed)
    keyed = [fixarr([fixarr([H(v), signed])]) for v in digest_values()] + entries(bin32, SCALARS[::6], signed)[:24]
    votes = small.struct_values(("vks", "hvs"), [fixarr([fixarr([bin32(7), signed])]), fixarr([fixarr([a, signed])])], [h(keyed[::2]), h(addressed[1::11])])
    digests = [fixarr([fixarr([H(v), fixarr([empty, empty])])]) for v in digest_values()[::2]] + entries(bin32, SCALARS[::6], fixarr([empty, empty]))
    state = variant_values(("Q", "N"), digest_values())
    height = small.struct_values(("qst", "vts"), [s("N"), empty], [state, h([fixarr([fixarr([bin32(1), v])]) for v in votes] + digests)])
    word = lambda i: H("ce%08x" % (i * i))
    heights = [fixarr([fixarr([H("07"), v])]) for v in list(dict.fromkeys(height))] + entries(word, SCALARS[::2], fixarr([s("N"), empty]))
    inner = small.struct_values(("name", "hsc", "i"), [s("ab"), fixarr([half, H("02")]), empty], [
        names, h(small.struct_values(("q", "i"), [half, H("02")], [nums, nums[::4]])), h(heights)])
    quorum = small.struct_values(("h", "a", "b"), [bin32(5), fixarr([fixarr([a, signed])]), empty], [digest_values()[::2], h(addressed[::2]), h(addressed[1::19])])
    quorum += renamed(("h", "a", "b"), [bin32(5), fixarr([fixarr([a, signed])]), empty], {"h": "l1_hash", "a": "hot_user_to_signature", "b": "hard_voter_to_signature"})
    quorums = [fixarr([fixarr([H("07"), v])]) for v in quorum] + vectors(fixarr([H("07"), fixarr([bin32(5), empty, empty])])) + [
        fixarr([v]) for v in [fixarr([H(v), fixarr([bin32(5), empty, empty])]) for v in ints] + [
            fixarr([H("07")]), empty, H("c400"), H("c40107"), fixarr([H("07"), fixarr([bin32(5), empty, empty]), none]), H("80"), fixmap([(H("07"), none)])]]
    clocks = [fixarr([fixarr([H("05"), v])]) for v in small.struct_values(("t",), [TIME], [times])] + entries(word, SCALARS[::2], fixarr([TIME]))
    last = small.struct_values(("q", "l"), [H("c3"), bin32(9)], [h(SCALARS), digest_values()[::2]])
    f56_names = ("tracker", "qrs", "highest_quorum_height", "htm", "adu", "h")
    f56_base = [fixarr([s("ab"), fixarr([half, H("02")]), empty]), empty, H("07"), empty, half, fixarr([H("c3"), none])]
    f56 = small.struct_values(f56_names, f56_base, [h(inner), h(quorums), ints, h(clocks), nums, h(last)])
    f56 += renamed(f56_names, f56_base, {"qrs": "quorum_l1_hashes"})
    out = {53: f53, 56: f56, 57: f56[::11]}
    out = {i: list(dict.fromkeys(small.scalars.VALUES + [v.hex() or "-" for v in SCALARS + out[i]])) for i in out}
    return {i: [v for v in out[i] if len(v) < 2 * 0xE80] for i in out}


def accounts_pairs(key, odd_keys, v):
    """entries(), and a repeated key before an entry that fails."""
    one = b"\x92" + key(1) + v
    return entries(key, odd_keys, v) + [H("93") + one + one + H("c0"), H("93") + one + one, H("93") + one + one + H("92") + key(2),
                                        H("92") + one + H("92") + key(1) + H("c1"), H("92") + one + H("91") + key(1)]


small.VALUES = VALUES = values()


def flag(value):
    if value > 1:
        raise AssertionError("flag %d" % value)
    return value


def signature(row):
    """Two 256-bit little-endian numbers and a byte."""
    return "%x~%x~%d" % (int.from_bytes(row[:32], "little"), int.from_bytes(row[32:64], "little"), row[64])


def optional_float(row, at):
    return "%016x" % words(row[at + 8:at + 16])[0] if flag(struct.unpack_from("<I", row, at)[0]) else "none"


def optional_ip(row, at):
    return ".".join("%d" % b for b in row[at + 1:at + 5]) if flag(row[at]) else "none"


def priority(memory, at):
    row = memory.bytes_at(at, 0xB0)
    w = words(row)
    bids = "none"
    if w[17] != 1 << 63:
        bids = many(["%d.%d.%d.%s.%d.%d.%d/%s/%s" % (
            words(r[24:32])[0], words(r[16:24])[0], words(r[40:48])[0], words(r[8:16])[0] if flag(struct.unpack_from("<I", r, 0)[0]) else "none",
            words(r[48:56])[0], words(r[32:40])[0], words(r[56:64])[0], optional_ip(r, 64), optional_ip(r, 69))
            for r in trackers.vector(memory, w[17:20], 80)])
    paid = ["%s=%d/%d/%d/%d" % ((r[40:60].hex(),) + struct.unpack_from("<QQqq", r)) for r in accounts.indexed(memory, at + 64, 64, 40)]
    rate = "%016x/%016x/%016x/%s/%d/%s" % (w[4], w[5], w[6], optional_float(row, 0), flag(row[56]), optional_float(row, 16))
    return "priority:%s;%d;%s;%s;%d" % (bids, w[20], accounts.table(paid), rate, w[21])


def signers(memory, at):
    return many(["%s=%s" % (r[:20].hex(), signature(r[24:])) for r in ordered(ring(memory, at, 96), lambda r: r[:20])])


def sub_ring(memory, at, stride):
    """The rows of a ring with the address of each."""
    capacity, pointer, head, length = (memory.read(at + 8 * i, 8) for i in range(4))
    ring(memory, at, stride)
    return [pointer + stride * ((head + i) % capacity) for i in range(length)]


def hash_tracker(memory, at):
    row = memory.bytes_at(at, 0xB8)
    w = words(row)
    heights = []
    keys = []
    for p in sub_ring(memory, at + 0x18, 80):
        keys.append(memory.read(p, 8))
        tag = flag(memory.read(p + 0x28, 1))
        votes = []
        digests = []
        for q in sub_ring(memory, p + 8, 96):
            digests.append(memory.bytes_at(q, 32))
            keyed = ["%s=%s" % (r[:32].hex(), signature(r[32:])) for r in ordered(ring(memory, q + 32, 104), lambda r: r[:32])]
            votes.append("%s{%s|%s}" % (digests[-1].hex(), many(keyed), signers(memory, q + 64)))
        ordered(digests, bytes)
        heights.append("%d=%s[%s]" % (keys[-1], "N" if tag else memory.bytes_at(p + 0x29, 32).hex(), many(votes)))
    ordered(keys, int)
    quorums = [trackers.words(r[:8])[0:1] + (r[0x48:0x68].hex(),) for r in trackers.vector(memory, w[9:12], 0x68)]
    quorums = ["%d/%s/%s/%s" % (n, digest, signers(memory, w[10] + 0x68 * i + 8), signers(memory, w[10] + 0x68 * i + 0x28)) for i, (n, digest) in enumerate(quorums)]
    clocks = ["%d=%s" % (words(r[:8])[0], time(r, 8)) for r in ordered(ring(memory, at + 0x60, 24), accounts.words_first)]
    return "votes:%s;%016x/%016x;%s;%s;%d;%s;%016x;%d/%s" % (
        accounts.text(memory, row[:24]), w[7], w[8], many(heights, ","), many(quorums), w[16], many(clocks), w[17], flag(row[0x90]),
        row[0x92:0xB2].hex() if flag(row[0x91]) else "none")


def accepted(index, res):
    writes = {k for k in res.writes if k not in small.TEMPS}
    slots, start = WRITES[index]
    if writes != slots:
        raise AssertionError("writes %s" % sorted(hex(k) for k in writes))
    return (priority if index == 53 else hash_tracker)(res.m.memory, res.frame + start)


small.accepted, small.error, small.outcome = accepted, maps.error, accounts.outcome
derive, render = small.derive, small.render


def derive_all(reader):
    """derive() of every field, the values shared out among a few processes."""
    jobs = [(index, small.VALUES[index][at:at + 100]) for index in FIELDS for at in range(0, len(small.VALUES[index]), 100)]
    global _reader
    _reader = reader
    with multiprocessing.get_context("fork").Pool(min(6, os.cpu_count() or 1)) as pool:
        return [row for part in pool.imap(_job, jobs) for row in part]


def _job(job):
    small.VALUES = {job[0]: job[1]}
    return derive(_reader, fields=[job[0]])


def main():
    blob = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    if hashlib.sha256(blob).hexdigest() != small.SHA256:
        raise SystemExit("target digest mismatch")
    image = x86_115.Image(blob)
    trackers._psllq(image)
    for pc in accounts.PSLLQ + PSLLQ:
        accounts._psllq(image, pc)
    for pc in accounts.FS + FS:
        accounts._fs(image, pc)
    for pc in MOVHLPS:
        _movhlps(image, pc)
    small.check_static(image)
    reader = accounts.Reader(image)
    rows = derive_all(reader)
    records = render(rows)
    path = HERE / "records.tsv"
    if "--write" in sys.argv:
        path.write_text(records)
    elif path.read_text() != records:
        raise SystemExit("records.tsv differs from the derived rows")
    for index in FIELDS:
        by = {}
        for row in rows:
            if row[0] == index:
                by[row[4].split(":")[0]] = by.get(row[4].split(":")[0], 0) + 1
        print("field %2d %-5s %s" % (index, FIELDS[index][0], " ".join("%s=%d" % kv for kv in sorted(by.items()))))
    caught = 0

    def control(label, only="", **kw):
        """Rerun every 19th value of one field (or those holding `only`) with a change; it must differ from the records."""
        nonlocal caught
        index = kw["fields"][0]
        expected = [r for r in rows if r[0] == index and only in r[2]][::1 if only else 19]
        small.VALUES = {index: [r[2] for r in expected]}
        try:
            hit = derive(reader, **kw) != expected
        except (AssertionError, x86_115.Halt):
            hit = True
        small.VALUES = VALUES
        caught += hit
        print("control %s:" % label, "caught" if hit else "MISSED")
    for addr, byte in ((0x32E2708, 0x05), (0x2FEEFEC, 0x01), (0x3668E50, 0x01)):
        if blob[image.offset(addr)] != byte:
            raise SystemExit("control byte %#x" % addr)
    control("1 (0x32e2706 default gm 5 -> 6)", only="81a100c0", patches={0x32E2708: 0x06}, fields=[53])
    control("2 (key lhvT)", fields=[56], rename="lhvT")
    control("3 (0x2feefeb hot_user_to_signature is field 1 -> 2)", only=s("hot_user_to_signature").hex(), patches={0x2FEEFEC: 0x02}, fields=[56])
    control("4 (0x3668e4c name N is variant 1 -> 0)", only="91920792a14e90", patches={0x3668E50: 0x00}, fields=[56])
    for n, old, new in ((5, "/1.2.3.4/", "/1.2.4.3/"), (6, "~203~27", "~302~27")):
        flipped = records.replace(old, new, 1)
        hit = flipped != records and flipped != render(rows)
        caught += hit
        print("control %d (records row, %s -> %s):" % (n, old, new), "caught" if hit else "MISSED")
    if caught != 6:
        raise SystemExit("a control was missed")
    print("rows=%d fields=%d controls=6/6 OK" % (len(rows), len(FIELDS)))


if __name__ == "__main__":
    main()

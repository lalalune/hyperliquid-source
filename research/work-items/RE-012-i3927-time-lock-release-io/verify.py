"""RE-012 #3927. The requests, texts, waits and flags behind TimeLockIo in node #115. Read only; the target is never run."""
import importlib.util
import json
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("startup_panic", HERE.parent/"RE-012-i3927-validator-home-checks/startup_panic.py")
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)
L, check, target = S.L, S.check, S.target

PREPARE, FORMAT = 0x1535930, 0x141e3a0  # a curl command without a body; alloc::fmt::format of a template
LATEST, METADATA, PUBLISHER_METADATA, RELEASE, FETCH, DOWNLOAD, ALERTER = (
    0x15880c0, 0x1585990, 0x1586d10, 0x15a20a0, 0x15a12e0, 0x15a3800, 0x5a35f50)
# Every request of the alerter: function, call, the store of Option<connect timeout>, seconds.
REQUESTS = [
    (LATEST, 0x1588212, "mov qword ptr [rsp + 0x10], 0", 0x15881ff, None),
    (METADATA, 0x1585bf5, "mov qword ptr [rsp + 0x190], 0", 0x1585bdc, None),
    (PUBLISHER_METADATA, 0x1586f75, "mov qword ptr [rsp + 0x1a0], 0", 0x1586f5c, None),
    (DOWNLOAD, 0x15a3855, "mov qword ptr [rsp + 8], 1", 0x15a3820, (0x15a3829, "mov qword ptr [rsp + 0x10], 5")),
    (FETCH, 0x15a17d3, "mov qword ptr [rsp + 0x10], 1", 0x15a179f, (0x15a17a8, "mov qword ptr [rsp + 0x18], 5")),
    (ALERTER, 0x5a3684b, "mov qword ptr [rsp + 0x160], 1", 0x5a36805, (0x5a36811, "mov qword ptr [rsp + 0x168], 5")),
]
# The other callers of 0x1535930: node and hotfix metadata, and the public address lookup's reader.
OTHERS = {0x1562b3a, 0x15865a5, 0x158795c}
# (function, lea of the template, its bytes)
TEXTS = [
    (LATEST, 0x15880fc, b"\xc0\x07/active\x00"), (LATEST, 0x15881a9, b"\xc0\x01/\xc0\x00"),
    (LATEST, 0x158826d, b"\x14latest_remote_index_\xc0\x00"),
    (RELEASE, 0x15a2547, b"\xc0\x01/\xc0\x01/\xc0\x00"), (RELEASE, 0x15a2ecb, b"\xc0\x01/\xc0\x09/hl-visor\x00"),
    (RELEASE, 0x15a27eb, b"\xc0\x0e_metadata.json\x00"), (RELEASE, 0x15a3197, b"\xc0\x01/\xc0\x00"),
    (FETCH, 0x15a1540, b"\x15/tmp/binary_download_\xc0\x00"), (FETCH, 0x15a15a6, b"\xc0\x0b.unverified\x00"),
    (FETCH, 0x15a163c, b"\xc0\x04.asc\x00"), (FETCH, 0x15a175a, b"\xc0\x04.asc\x00"),
    (FETCH, 0x15a1889, b"\x0dgpg --verify \xc0\x01 \xc0\x00"),
    (FETCH, 0x15a1d87, b"\x21download index did not increase: \xc0\x04 <= \xc0\x00"),
]
WAITS = [(FETCH, 0x15a18cb), (ALERTER, 0x5a368f7)]
# (function, instruction, text): the flag at +0x128 of the release record, which asks for a gpg signature.
FLAGS = [(RELEASE, 0x15a3075, "mov byte ptr [rbx + 0x128], 1"), (RELEASE, 0x15a3269, "mov byte ptr [rbx + 0x128], 0")]
# The binary, the signature file, gpg and the hash. Their order is in RE-012-i3912-binary-download.
FETCH_CALLS = [(0x15a1664, DOWNLOAD), (0x15a17d3, PREPARE), (0x15a18e2, 0x1561970), (0x15a1713, 0x15b8b50)]


def verify(img):
    code = {f: {i.address: i for i in img.insns(f)} for f in
            (LATEST, METADATA, PUBLISHER_METADATA, RELEASE, FETCH, DOWNLOAD, ALERTER)}

    def pin(function, at, text):
        ins = code[function].get(at)
        check(ins is not None and f"{ins.mnemonic} {ins.op_str}" == text, f"instruction {at:#x}")

    def lea(function, at):
        ins = code[function].get(at)
        check(ins is not None and ins.mnemonic == "lea", f"instruction {at:#x}")
        return img.rip_target(ins, ins.operands[1])

    callers = {at for kind, at, _ in img.refs_many([PREPARE])[PREPARE]}
    check(callers == {row[1] for row in REQUESTS} | OTHERS, f"callers of the request: {sorted(map(hex, callers))}")
    for function, call, store, at, seconds in REQUESTS:
        check(target(img, code[function][call]) == PREPARE, f"call {call:#x}")
        pin(function, at, store)
        if seconds:
            pin(function, *seconds)
    for function, at, text in TEXTS:
        check(img.read(lea(function, at), len(text)) == text, f"text {at:#x}")
    for function, at in WAITS:
        check(struct.unpack("<3d", img.read(lea(function, at), 24)) == (1.0, 3.0, 10.0), f"waits {at:#x}")
    for row in FLAGS:
        pin(*row)
    for at, callee in FETCH_CALLS:
        check(target(img, code[FETCH][at]) == callee, f"call {at:#x}")
    return dict(requests=[dict(function=hex(f), call=hex(c), connect_timeout=5 if s else None) for f, c, _, _, s in REQUESTS],
                other_callers=sorted(map(hex, OTHERS)), texts=len(TEXTS), waits=[1.0, 3.0, 10.0], flags=len(FLAGS))


# (byte, old, new, error, what it stands for)
CONTROLS = [
    (0x15a382e, 5, 6, "instruction 0x15a3829", "a connect timeout of 6 s"),
    (0x1588204, 0, 1, "instruction 0x15881ff", "a connect timeout for the index"),
    (0x15a326f, 0, 1, "instruction 0x15a3269", "a gpg signature for the publisher binary"),
    (0x466aa8+23, 0x40, 0x41, "waits 0x5a368f7", "other waits"),
    (0x43b947+5, ord("/"), ord("."), "text 0x15a2ecb", "another file name"),
]


def main():
    data = (HERE.parents[2]/"artifacts/node/115/hl-node").read_bytes()
    img = L.Image(data)
    record = verify(img)
    record["controls"] = []
    for at, old, new, error, what in CONTROLS:
        where = img.off(at)
        check(data[where] == old, f"control {at:#x}")
        changed = bytearray(data)
        changed[where] = new
        try:
            verify(L.Image(bytes(changed), check_digest=False))
        except ValueError as failure:
            check(str(failure) == error, f"control {at:#x}: {failure}")
        else:
            raise ValueError(f"insensitive {at:#x}")
        record["controls"].append(dict(va=hex(at), what=what, rejected=error))
    print(json.dumps(record, indent=1, sort_keys=True))


if __name__ == "__main__":
    main()

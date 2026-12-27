"""Static replay for the integer dispatch and row formatter of node #115.

Run at the repository root with PYTHONPATH=tools. No captured code runs.
"""
import hashlib
import json
from pathlib import Path
import struct

import capstone
from abci_preflight_result115 import read_va
from compaction_data_row_115 import ROW_FORMAT
from elf_index import sections
from fde_extents import fde_extents

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
APPLY = (0x60BF3A0, 0x60BF393, 0x60BF386, 0x60BF371, 0x60BF278,
         0x60BF2A5, 0x60BF278, 0x60BF3F6, 0x60BF3EC)
PARSE = (0x61D1480, 0x61D1B90, 0x61D1B30, 0x61D18A0, 0x61D1840,
         0x61D17D0, 0x61D1840, 0x61D1540, 0x61D1EF0)
EMIT = (0x60BAB78, 0x60BA678, 0x60BA678, 0x60BA8A8, 0x60BAF78,
        0x60BAF60, 0x60BAD90, 0x60BABB0, 0x60BA6B0)


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def show(insn):
    print(f"{insn.address:#x} {insn.bytes.hex()} {insn.mnemonic} {insn.op_str}".rstrip())


EXPECTED_OFFLINE_LOG_SHA256 = '3db04b0d0d38813057022ce7a6166378167cb407062ab2f41615b968aa4bda08'

def offline_log_exact_mismatch(value):
    import hashlib
    return None if hashlib.sha256(value).hexdigest() == EXPECTED_OFFLINE_LOG_SHA256 else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log', 'rb').read()):
        raise AssertionError('offline.log exact mismatch')
    if not __debug__:
        raise RuntimeError("Replay requires assertions")
    image = Path("artifacts/node/115/hl-node").read_bytes()
    assert digest(image) == TARGET
    print("Linux x86-64 node #115", TARGET, "Capstone", capstone.__version__)
    secs = sections(image)
    starts = {0x60BEDC0, 0x60BA600, 0x5EED6F0, 0x5F06BB0, *PARSE}
    frames = {r["start"]: r for r in fde_extents(image)[1]
              if r["section"] == ".text" and r["start"] in starts}
    windows = {w["start"]: w for w in json.loads(
        Path("research/byte-windows.json").read_bytes())["windows"]
        if w["start"] in starts}
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    bodies = {}
    for va in sorted(starts):
        frame = frames[va]
        end = frame["end"]
        raw = read_va(image, secs, va, end - va, True)
        w = windows[va]
        assert w["component"] == "foundation" and w["end"] == end
        assert w["target_body_sha256"] == digest(raw)
        source = w["source"]
        with open(source["path"], "rb") as stream:
            stream.seek(source["offset"])
            body = stream.read(len(raw))
        assert source["body_sha256"] == digest(body) and body == raw
        print(f"{va:#x}..{end:#x} FDE {frame['fde']:#x} {digest(raw)} equal")
        code = {i.address: i for i in md.disasm(raw, va)}
        assert sum(i.size for i in code.values()) == len(raw)
        bodies[va] = code

    def table(base, length):
        raw = read_va(image, secs, base, 4 * length)
        print(f"table {base:#x} {raw.hex()}")
        return tuple(base + disp for (disp,) in struct.iter_unpack("<i", raw))

    for host, base, expected in ((0x60BEDC0, 0x9786B4, APPLY),
                                 (0x60BA600, 0x978650, EMIT)):
        entries = table(base, len(expected))
        assert entries == expected, [hex(pc) for pc in entries]
        for kind, pc in enumerate(entries):
            print(f"kind {kind} entry {pc:#x}")
            calls = []
            for _ in range(11):
                insn = bodies[host][pc]
                show(insn)
                if insn.mnemonic == "call":
                    calls.append(insn.op_str)
                if insn.mnemonic == "jmp":
                    break
                pc += insn.size
            if host == 0x60BEDC0:
                assert hex(PARSE[kind]) in calls

    for va in sorted(set(PARSE)):
        code = bodies[va]
        for insn in code.values():
            show(insn)
        if va in (0x61D1540, 0x61D18A0):
            # RIP-relative LEA at the suffix switch, followed by movsxd/add.
            lea = code[va + 0x106]
            assert lea.bytes[:3] == b"\x48\x8d\x0d"
            base = lea.address + lea.size + struct.unpack("<i", lea.bytes[3:])[0]
            for index, pc in enumerate(table(base, 46)):
                char = chr(ord("G") + index)
                shift = {"T": 40, "G": 30, "M": 20, "K": 10}.get(char.upper())
                if shift:
                    assert code[pc].mnemonic == "shl"
                    assert code[pc].op_str == f"r15, {shift:#x}"
                    print(f"{char} {pc:#x} shift {shift}")
                else:
                    assert pc == va + 0x148

    for insn in bodies[0x5F06BB0].values():
        if insn.address < 0x5F06BE8:
            show(insn)
    fmt = ROW_FORMAT.encode("ascii") + b"\0"
    assert read_va(image, secs, 0x96C040, len(fmt)) == fmt
    print(f"0x96c040 {fmt!r}")
    for pc, insn in bodies[0x5EED6F0].items():
        if 0x5EEDAD0 <= pc <= 0x5EEDC20:
            show(insn)


if __name__ == "__main__":
    main()

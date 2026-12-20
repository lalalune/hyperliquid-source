"""Trace the actual producers and their argument layouts on Linux node #115."""
import importlib.util
from pathlib import Path
import re

HERE = Path(__file__).resolve().parent
ref = HERE.parent / "RE-012-i3911-paired-report-writers/verify_pairs.py"
spec = importlib.util.spec_from_file_location("report_base", ref)
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
q, r, p, elf, require = base.q, base.r, base.p, base.elf, base.require

# Clock, row, offset of the call in the clock, label address and bytes.
# 'reject' uses a format template with a 32-byte prefix and an argument.
CASES = {
    "quorum": (0x2D4EBD0, 0x25EC3D0, 0x166, 0x6055CF, b"closing gossip stream because no quorum yet"),
    "reject": (0x2D4D2C0, 0x25F4D70, 0x177, 0x4359F6, b"\x20rejecting gossip stream because \xc0\0"),
    "state": (0x2D4DE70, 0x25EF140, 0x166, 0x605736, b"successfully sent abci_state"),
    "kvs": (0x2D4CEA0, 0x25F65E0, 0x166, 0x605768, b"successfully sent evm kvs"),
    "greeting": (0x2D4D0B0, 0x25F6EE0, 0x165, 0x454700, b"got tcp greeting"),
    "state_error": (0x2D4D9D0, 0x25ECC10, 0x184, 0x60571D, b"could not send abci_state"),
    "kvs_error": (0x2D4D750, 0x25F0600, 0x184, 0x605752, b"could not send evm kvs"),
}
# Label LEA, producer call, start of the argument, in that order.
PATHS = {
    0x2ACCEE0: {
        "greeting": (0x2ACD82A, 0x2ACD866, 0x2D0),
        "reject": (0x2ACDC9E, 0x2ACDD23, 0x2D0),
        "kvs": (0x2ACEA76, 0x2ACEAB5, 0x2D0),
        "state_error": (0x2ACEE90, 0x2ACEEDA, 0x2D0),
        "state": (0x2ACEFE5, 0x2ACF032, 0x2D0),
        "kvs_error": (0x2ACF20B, 0x2ACF24F, 0x2348),
    },
    0x2AD0DB0: {
        "greeting": (0x2AD1724, 0x2AD1760, 0x2A0),
        "reject": (0x2AD1BB9, 0x2AD1C3E, 0x2A0),
        "quorum": (0x2AD1D1D, 0x2AD1D5A, 0x2A0),
        "kvs": (0x2AD2A7F, 0x2AD2ABB, 0x2A0),
        "state_error": (0x2AD2E66, 0x2AD2EB0, 0x2A0),
        "state": (0x2AD2FB8, 0x2AD3005, 0x2A0),
        "kvs_error": (0x2AD31E7, 0x2AD321C, 0x50),
    },
}
FLAGS = {"greeting", "state", "state_error"}
ERRORS = {"kvs_error", "state_error"}


def producer(a, name, origin):
    lea, pc, sp = origin
    clock, row, site, ptr, text = CASES[name]
    ins = base.site(a, pc, clock)
    base.site(clock, clock+site, row)
    op = ins[lea]
    require(op.mnemonic == "lea" and "rip" in op.op_str and
            r.destination(op.bytes, lea, 3) == ptr and r.read(ptr, len(text)) == text, "label")
    begin = lea
    transfers = [(i, x) for i, x in ins.items() if lea < i < pc]
    require(any(x.mnemonic == "lea" and x.op_str == f"rdx, [rsp + {sp:#x}]"
                for _, x in transfers), "record pointer")
    want = {0: "qword", 8: "qword"}
    if name == "reject":
        want.update({16: "qword", 24: "dword", 32: "qword"})
        slots = [r.destination(x.bytes, i, 2) for i, x in transfers
                 if x.mnemonic == "call" and x.bytes[:2] == b"\xff\x15"]
        require(slots == [0x64DF6E8, 0x64E7328] and
                [r.dyn[k] for k in slots] == [0x141E3A0, 0x4FAC6A0], "owned label")
    else:
        want[24 if name in ERRORS else 16] = "dword"
    if name in FLAGS:
        want[28 if name in ERRORS else 20] = "byte"
    if name in ERRORS:
        want.update({16: "movsd", 32: "xmmword", 48: "qword"})
        # Include both stores of the trailing string, before the label LEA.
        begin, = [i for i, x in ins.items() if lea-48 < i < lea and
                  x.mnemonic == "mov" and x.op_str.startswith(f"qword ptr [rsp + {sp+48:#x}], ")]
    elif name not in ("reject", "greeting"):
        want[24] = "qword" if name == "quorum" else "movsd"
    observed = {}
    for i, x in ins.items():
        if not begin <= i < pc or not x.mnemonic.startswith("mov"):
            continue
        store = re.fullmatch(r"(\w+) ptr \[rsp \+ (0x[0-9a-f]+)\], (.+)", x.op_str)
        if store is None:
            continue
        offset = int(store[2], 16)-sp
        require(offset not in observed, "overwritten input")
        observed[offset] = "movsd" if x.mnemonic == "movsd" else store[1]
        if name != "reject" and offset in (0, 8):
            require(store[3] == (op.op_str.split(",")[0] if not offset else hex(len(text))), "slice")
    require(observed == want, f"transfers at {pc:#x} {observed}")
    print(name, hex(pc), hex(ptr), hex(clock), hex(row), sorted(want.items()))
    return dict(name=name, producer=a, call=pc, start=begin, lea=lea, argument_offset=sp,
                clock=clock, row=row, label=ptr, text=text.hex(), stores=sorted(want.items()),
                code=r.read(begin, pc+5-begin).hex())


def producers():
    return [producer(a, name, loc) for a, paths in PATHS.items() for name, loc in paths.items()]

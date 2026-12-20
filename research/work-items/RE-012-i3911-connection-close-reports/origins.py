"""Producer arguments for eight #115 diagnostic lines from six functions."""
import importlib.util
from pathlib import Path
import re

HERE = Path(__file__).resolve().parent
ref = HERE.parent / "RE-012-i3911-paired-report-writers/verify_pairs.py"
spec = importlib.util.spec_from_file_location("connection_bindings", ref)
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
q, r, p, elf, require = base.q, base.r, base.p, base.elf, base.require

# Source entry, clocked function, JSON row, offset of call within clocked function.
CASES = {
    "age": ("age", 0x2D4DC50, 0x25EFDC0, 0x172),
    "verification": ("failed", 0x2D4CC20, 0x25F4750, 0x17E),
    "check": ("check_ip", 0x2D4D540, 0x25F0250, 0x165),
    "read": ("read_error", 0x2D4E2A0, 0x25F7350, 0x17E),
    "terminal": ("disconnect", 0x2D4E730, 0x25F4170, 0x18B),
    "rejection": ("failed", 0x4E3D890, 0x50DF590, 0x17E),
    "request": ("read_error", 0x4E3FB80, 0x50E29A0, 0x17E),
    "request_error": ("request_error", 0x4E3DB10, 0x50E9700, 0x191),
}
LABELS = {
    0x6056DE: b"dropping connection", 0x6056F1: b"max connection age reached",
    0x605615: b"closing gossip stream because failed to verify peer",
    0x6055B4: b"connection checks timed out", 0x605663: b"handle_stream_connection",
    0x6055FA: b"could not read tcp greeting", 0x93ACD7: b"could not send rejection greeting",
    0x93AAFE: b"request",
}
# Name, first transfer, label LEA, literal VA, call, stack offset of record.
SITES = {
    0x2ACCEE0: (
        ("read", 0x2ACD5EE, 0x2ACD608, 0x6055FA, 0x2ACD63B, 0x2D0),
        ("verification", 0x2ACDAF8, 0x2ACDB0F, 0x605615, 0x2ACDB45, 0x3258),
        ("check", 0x2ACDEA7, 0x2ACDEA7, 0x6055B4, 0x2ACDEDC, 0x2D0),
        ("terminal", 0x2AD060B, 0x2AD0646, 0x6056DE, 0x2AD0683, 0x2D0),
        ("age", 0x2AD085A, 0x2AD085A, 0x6056DE, 0x2AD08AA, 0x2D0),
    ),
    0x2AD0DB0: (
        ("read", 0x2AD15EE, 0x2AD1605, 0x6055FA, 0x2AD163B, 0x2A0),
        ("verification", 0x2AD1A13, 0x2AD1A2D, 0x605615, 0x2AD1A63, 0x2320),
        ("check", 0x2AD1EC1, 0x2AD1EC1, 0x6055B4, 0x2AD1EF6, 0x2A0),
        ("terminal", 0x2AD461B, 0x2AD4656, 0x6056DE, 0x2AD4690, 0x2A0),
        ("age", 0x2AD4867, 0x2AD4867, 0x6056DE, 0x2AD48B7, 0x2A0),
    ),
    0x2AD5980: (("check", 0x2AD60B1, 0x2AD60B1, 0x605663, 0x2AD60E9, 0x370),),
    0x2AD6560: (("check", 0x2AD6C91, 0x2AD6C91, 0x605663, 0x2AD6CC9, 0x370),),
    0x5A60A50: (
        ("request", 0x5A6139B, 0x5A613B3, 0x93AAFE, 0x5A613E5, 0xF0),
        ("request_error", 0x5A6166C, 0x5A6169B, 0x93AAFE, 0x5A616D0, 0xF0),
    ),
    0x5A645E0: (("rejection", 0x5A64819, 0x5A64828, 0x93ACD7, 0x5A6484E, 0x38),),
}


def producer(a, path):
    kind, begin, lea, addr, pc, sp = path
    _, clock, row, site = CASES[kind]
    ins = base.site(a, pc, clock)
    base.site(clock, clock+site, row)

    def label(at, key):
        op = ins[at]
        value = LABELS[key]
        require(op.mnemonic == "lea" and "rip" in op.op_str and
                r.destination(op.bytes, at, 3) == key and r.read(key, len(value)) == value,
                "literal")
        return op.op_str.split(",")[0], len(value)

    require(any(lea < i < pc and op.mnemonic == "lea" and op.op_str == f"rdx, [rsp + {sp:#x}]"
                for i, op in ins.items()), "argument")
    stores = {}
    for at, op in ins.items():
        if not begin <= at < pc or not op.mnemonic.startswith("mov"):
            continue
        store = re.fullmatch(r"(\w+) ptr \[rsp \+ (0x[0-9a-f]+)\], (.+)", op.op_str)
        if store is None:
            continue
        off = int(store[2], 16) - sp
        require(off not in stores, "overwritten transfer")
        stores[off] = (store[1], store[3])
    pos = 24 if kind in ("terminal", "request_error") else 0
    require((stores[pos][1], int(stores[pos+8][1], 0)) == label(lea, addr), "label")
    widths = {pos: "qword", pos+8: "qword"}
    if kind == "terminal":
        widths.update({0: "qword", 8: "qword", 16: "qword", 40: "qword",
                       48: "dword", 52: "qword", 60: "dword"})
    elif kind == "request_error":
        widths.update({0: "xmmword", 16: "qword", 40: "dword",
                       48: "qword", 56: "qword", 64: "qword"})
    else:
        widths[16] = "dword"
        if kind == "age":
            widths.update({24: "qword", 32: "qword"})
            require((stores[24][1], int(stores[32][1], 0)) == label(lea+34, 0x6056F1), "reason")
        elif kind != "check":
            widths.update({24: "xmmword", 40: "qword"})
    require({o: value[0] for o, value in stores.items()} == widths, f"stores at {pc:#x} {stores}")
    print(kind, hex(pc), hex(addr), hex(clock), hex(row), sorted(widths.items()))
    return dict(name=kind, producer=a, first=begin, call=pc, label=addr, argument=sp,
                text=LABELS[addr].decode(), widths=sorted(widths.items()), clock=clock,
                row=row, code=r.read(begin, pc+5-begin).hex())


def producers():
    return [producer(a, spec) for a, paths in SITES.items() for spec in paths]

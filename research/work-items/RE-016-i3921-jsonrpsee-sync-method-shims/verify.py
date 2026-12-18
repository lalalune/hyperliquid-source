"""Compare rebuilt jsonrpsee sync-method call_once shims with eleven node 115 FDEs. Static; runs no node code."""
import struct
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from rebuild_match import Node, Spec, main, require  # noqa: E402

SHIM = r"^_ZN4core3ops8function6FnOnce40call_once.u7b..u7b.vtable.shim.u7d..u7d.17h"
STARTS = (0x2DD50D0, 0x2DD5170, 0x2DD5210, 0x2DD5760, 0x2DD5800, 0x2DD5C60, 0x2DD5DF0,
          0x2DD60F0, 0x2DD6190, 0x2DD64A0, 0x2DD6540)
SPEC = Spec(
    packet=HERE,
    package="rpcshim",
    targets=[(a, SHIM) for a in STARTS],
    anchors={r"^_Unwind_Resume": 0x63F0A50, r"panic_in_cleanup": 0x64DF4C0},
)


def check_vtables():
    """Each shim is the call_once slot of a dyn Fn vtable of an 8-byte closure whose call and call_mut
    slots hold the function the shim calls. The closure drop releases the same Arc as the shim (one GOT
    slot per context type: nine shims share one, two have one each)."""
    node = Node()
    by_got = {}
    for start in STARTS:
        slots = [s for s, v in node.pointers.items() if v == start]
        require(len(slots) == 1, "one vtable slot for %#x" % start)
        base = slots[0] - 24
        size, align = struct.unpack("<QQ", node.read(base + 8, 16))
        body = node.pointers.get(base + 32)
        require((size, align) == (8, 8) and body == node.pointers.get(base + 40), "vtable of %#x" % start)
        call = node.read(start + 0x50, 5)
        require(call[0] == 0xE8 and start + 0x55 + struct.unpack("<i", call[1:])[0] == body, "shim calls the body")
        drop = node.pointers[base]
        code = node.read(drop, 16)
        require(code[:9] == bytes.fromhex("488b07f048ff087506") and code[9:11] == b"\xff\x25", "Arc drop %#x" % drop)
        got = drop + 15 + struct.unpack("<i", code[11:15])[0]
        for at in (start + 0x60, start + 0x7F):
            require(node.read(at, 2) == b"\xff\x15" and at + 6 + struct.unpack("<i", node.read(at + 2, 4))[0] == got,
                    "shim %#x drops the same Arc as its vtable" % start)
        by_got.setdefault(got, []).append(start)
        print("vtable %#x: drop %#x (Arc, drop_slow via GOT %#x), size 8, align 8, call_once %#x, call_mut and call %#x" % (
            base, drop, got, start, body))
    require(sorted(map(len, by_got.values())) == [1, 1, 9], "three contexts: nine, one and one shims")


if __name__ == "__main__":
    check_vtables()
    sys.exit(main(SPEC))

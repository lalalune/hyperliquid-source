"""Compare the rebuilt L4 snapshot encoders with nineteen node 115 FDEs. Static; runs no node code."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from rebuild_match import Node, Spec, main, require  # noqa: E402

ROW = r"^_ZN8l4_types1_79_.*Row.*9serialize"
BOOK = r"^_ZN8l4_types1_84_.*Snapshot.*9serialize"
SIDES = r"rmp_serde[.][.]encode[.][.]Serializer.*24serialize_newtype_struct"
JSON_SIDES = r"serde_json[.][.]ser[.][.]Serializer.*24serialize_newtype_struct"
LIST = r"^_ZN10serde_core3ser10Serializer11collect_seq"
ROWS = (0x22B8590, 0x22B8700, 0x22B8860, 0x22B89C0, 0x22B8C90, 0x22B8E00)
BOOKS = (0x22B90D0, 0x22B92C0, 0x22B94F0, 0x22B9660, 0x22B9850, 0x22B99C0)
SPEC = Spec(
    packet=HERE,
    package="l4_app",
    targets=[(a, ROW) for a in ROWS] + [(a, BOOK) for a in BOOKS]
    + [(a, SIDES) for a in (0x2270260, 0x22703E0, 0x22718D0, 0x2273DC0)]
    + [(a, JSON_SIDES) for a in (0x229A790, 0x229AA10)] + [(0x255DA10, LIST)],
    anchors={r"^_rjem_sdallocx": 0x64DF4A0, r"^_Unwind_Resume": 0x63F0A50,
             r"impl_serde9serialize13serialize_raw": 0x2630FD0,
             r"Serialize.*for.*order[.][.]Order[$]GT": (0x25DD560, 0x25DDAB0, 0x25DDF30),
             r"Serialize.*for.*order[.][.]OrderWithPriority[$]GT": (0x23F6EC0, 0x23F7170, 0x23F73D0)},
)
STRIDES = (  # sequence encoder, its stride multiplication, row bytes, row encoder it calls, that call
    (0x2206130, 0x2206151, 0xD0, 0x22B8590, 0x22061F3), (0x221BDB0, 0x221BDD1, 0xC8, 0x22B8700, 0x221BE73),
    (0x22269F0, 0x2226A11, 0xD0, 0x22B8860, 0x2226AB3), (0x2249F00, 0x2249F21, 0xC8, 0x22B8C90, 0x2249FC3),
    (0x2538070, 0x25380CC, 0xD0, 0x22B8E00, 0x25381DF), (0x255DA10, 0x255DA6C, 0xC8, 0x22B89C0, 0x255DB7F))
ORDERS = {0x22B8590: 0x23F7170, 0x22B8700: 0x25DDAB0, 0x22B8860: 0x23F73D0,
          0x22B89C0: 0x25DD560, 0x22B8C90: 0x25DDF30, 0x22B8E00: 0x23F6EC0}


def check_strides():
    """Byte-identical rows differ in element size: 0xc8 holds the 168-byte order, 0xd0 the 176-byte one."""
    node = Node()
    for start, at, size, row, call in STRIDES:
        require(start < at < node.fdes[start], "stride site")
        require(node.read(at, 2) in (b"\x48\x69", b"\x49\x69") and node.read(at + 3, 4) == size.to_bytes(4, "little"),
                "stride of %#x" % start)
        require(call in node.calls_to(row) and start < call < node.fdes[start], "row call in %#x" % start)
        wide = ORDERS[row] in (0x23F6EC0, 0x23F7170, 0x23F73D0)
        require(wide == (size == 0xD0), "row size and order encoder")
        require(any(row < c < node.fdes[row] for c in node.calls_to(ORDERS[row])), "order call in %#x" % row)
        print("stride: sequence %#x has %#x-byte rows, row %#x, order %#x" % (start, size, row, ORDERS[row]))

if __name__ == "__main__":
    check_strides()
    sys.exit(main(SPEC))

"""Third set of serializers of the saved state in node #115; the commands are those of the first packet's census.py.

census.py                        recheck the stored records against the captured node
census.py --scan OUT MODE UNITS  compare the objects of `build.sh OUT MODE UNITS` with every uncompared function, write OUT.pkl
census.py --select PKL...        choose the records from scan results
census.py --register             write the registry shard
"""
import importlib.util
from pathlib import Path
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("first", HERE.parent / "RE-002-node115-state-sequence-writers/census.py")
first = importlib.util.module_from_spec(spec)
spec.loader.exec_module(first)

first.HERE = HERE
first.WINDOW_PREFIX = "node115-state-sequence-writers-c-"
first.SHARD = "research/byte-windows/state-sequence-writers-c.json"
# start: (component, what it writes); the component is that of the registered sibling writers with the same caller
first.OWNERS = {
    0x2402ED0: ("orderbook", "trigger order record"),
    0x2403220: ("orderbook", "trigger order record, buffered"),
    0x24035D0: ("orderbook", "trigger order record, buffered"),
    0x2403980: ("orderbook", "trigger order record"),
    0x2D16080: ("orderbook", "open order data of one perp, buffered"),
    0x2D164F0: ("orderbook", "open order data of one perp"),
    0x2D38310: ("orderbook", "trailing stop order record, buffered"),
    0x2D38FB0: ("orderbook", "trailing stop order record, buffered"),
    0x38CC0A0: ("orderbook", "trailing stop order record, buffered"),
    0x38CC570: ("orderbook", "trailing stop order record, buffered"),
    0x44847B0: ("orderbook", "open order data of one perp"),
    0x4484A00: ("orderbook", "open order data of one perp, buffered"),
    0x4495000: ("orderbook", "price level record, buffered"),
    0x4495780: ("orderbook", "price level record"),
    0x449CD00: ("orderbook", "trigger order record, buffered"),
    0x449D0B0: ("orderbook", "trigger order record"),
    0x517D1F0: ("orderbook", "open order data of one perp, buffered"),
    0x517D660: ("orderbook", "open order data of one perp"),
    0x5A1F670: ("orderbook", "trailing stop order record, buffered"),
    0x5A20360: ("orderbook", "trailing stop order record, buffered"),
    0x5A23A50: ("orderbook", "trigger order record, buffered"),
    0x5A240F0: ("orderbook", "trigger order record"),
    0x5A24440: ("orderbook", "trigger order record, buffered"),
    0x5A247F0: ("orderbook", "trigger order record"),
}

if __name__ == "__main__":
    first.main(sys.argv[1:])

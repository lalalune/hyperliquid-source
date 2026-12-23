"""OrderCore MessagePack writers of the saved book in node #115; the commands are those of RE-002-node115-state-sequence-writers's census.py.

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
first.WINDOW_PREFIX = "node115-p18-ordercore-rmp-"
first.SHARD = "research/byte-windows/fp-p18-ordercore-rmp.json"
# start: (component, what it writes); the component is that of the registered sibling writers with the same caller
first.OWNERS = {
    0x449ADD0: ("orderbook", "OrderCore record, MessagePack"),
    0x5195DD0: ("orderbook", "OrderCore record, MessagePack"),
}

if __name__ == "__main__":
    first.main(sys.argv[1:])

"""Functions of node #115 that are a registered neighbour with another row, field or state layout.

The commands are those of the census.py of RE-002-node115-state-sequence-writers.

census.py                        recheck the stored records against the captured node
census.py --scan OUT CASE UNITS  compare the objects of `build.sh OUT CASE UNITS` with every uncompared function, write OUT.pkl
census.py --select PKL...        choose the records from scan results
census.py --register             write the registry shard
"""
import importlib.util
from pathlib import Path
import re
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("first", HERE.parent / "RE-002-node115-state-sequence-writers/census.py")
first = importlib.util.module_from_spec(spec)
spec.loader.exec_module(first)

first.HERE = HERE
first.WINDOW_PREFIX = "node115-neighbour-layout-variants-"
first.SHARD = "research/byte-windows/neighbour-layout-variants.json"
# start: (component, what it does); the component is that of the registered neighbour
first.OWNERS = {
    0x22E56A0: ("orderbook", "perp TWAP order validation, compact state layout"),
    0x237F8F0: ("foundation", "Vec::from_iter of VecDeque::IntoIter, rows of 304 bytes (a vote action and its value state)"),
    0x2753840: ("orderbook", "per-clearinghouse order admission check"),
    0x2771210: ("consensus", "vote payload of (user, wei), MessagePack"),
    0x4667D20: ("orderbook", "map entry with a pair map of 72-byte buckets, pretty JSON"),
    0x517D1F0: ("orderbook", "open order data of one perp, buffered"),
    0x5612BC0: ("consensus", "vote payload of (validator, last_epoch_round), MessagePack"),
    0x57C9F60: ("orderbook", "perp TWAP order validation, compact state layout"),
    0x5AED270: ("orderbook", "per-clearinghouse order admission check"),
    0x5AFCF60: ("consensus", "vote payload of (user, usd), MessagePack"),
    0x5AFD4B0: ("consensus", "vote payload of (u, n), MessagePack"),
}

# Three bodies call placeholders or another copy of a dependency function, which the shared selection drops. Each such callee was
# compared by hand with the callee of the registered neighbour at the same place (README, References); they stay marked "!".
first.packet.GENERIC = re.compile(first.packet.GENERIC.pattern + r"|mx_m::validate_perp|spec_from_iter|book::PerpData")

if __name__ == "__main__":
    first.main(sys.argv[1:])

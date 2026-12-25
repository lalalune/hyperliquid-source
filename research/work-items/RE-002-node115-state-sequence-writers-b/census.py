"""Second set of serializers of the saved state in node #115; the commands are those of the first packet's census.py.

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
first.WINDOW_PREFIX = "node115-state-sequence-writers-b-"
first.SHARD = "research/byte-windows/state-sequence-writers-b.json"
# start: (component, what it writes); the component is that of the registered sibling writers with the same caller
first.OWNERS = {
    0x2221CF0: ("abci", "tokens by id, sequence of (id, token)"),
    0x223B660: ("abci", "map of users to ordered token sets, sequence of (user, set)"),
    0x224C890: ("l1-shared", "votes on global actions, sequence of ((), key state)"),
    0x23502E0: ("orderbook", "trigger orders by order id, copied from a map into a vector"),
    0x23537F0: ("orderbook", "trigger orders by order id, copied from a map into a vector"),
    0x25D7DC0: ("risk", "outcome Template record"),
    0x25D82C0: ("risk", "outcome Template record, buffered"),
    0x2D387E0: ("orderbook", "trailing stop order record"),
    0x2D38A40: ("orderbook", "trailing stop order record"),
    0x38CBBE0: ("orderbook", "trailing stop order record"),
    0x38CBE40: ("orderbook", "trailing stop order record"),
    0x5A1FB40: ("orderbook", "trailing stop order record"),
    0x5A20100: ("orderbook", "trailing stop order record"),
    0x41646F0: ("abci", "deployers by token name, sequence of (name, user)"),
    0x52971D0: ("abci", "deployers by token name, sequence of (name, user)"),
    0x4174DB0: ("l1-shared", "votes on global actions, sequence of ((), key state)"),
    0x417C370: ("action-wire", "map of texts, sequence of (text, text)"),
    0x448FAE0: ("risk", "outcome Template record, buffered"),
    0x547C450: ("risk", "outcome Template record, buffered"),
    0x5289200: ("abci", "map of users to ordered token sets, sequence of (user, set)"),
    0x52A4860: ("abci", "tokens by id, sequence of (id, token)"),
    0x52BAB90: ("abci", "map of users to ordered sets of abstraction kinds, sequence of (user, set)"),
    0x5298230: ("orderbook", "order slab, sequence of vacant and occupied entries"),
    0x52E5A50: ("orderbook", "order slab, sequence of vacant and occupied entries"),
}

if __name__ == "__main__":
    first.main(sys.argv[1:])

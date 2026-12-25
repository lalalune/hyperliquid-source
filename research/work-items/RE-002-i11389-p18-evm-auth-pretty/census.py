"""Pretty JSON writer of SignedAuthorizationWire in node 115; the commands are those of the census.py of RE-002-node115-state-sequence-writers.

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
first.WINDOW_PREFIX = "node115-p18-evm-auth-pretty-"
first.SHARD = "research/byte-windows/fp-p18-evm-auth-pretty.json"
# start: (component, what it writes); evm owns the wire type, as for the registered MessagePack writers 0x44f2580 and 0x5b64580
first.OWNERS = dict([
    (0x44F2B90, ("evm", "Serialize for SignedAuthorizationWire (EVM wire), pretty JSON")),
])

if __name__ == "__main__":
    first.main(sys.argv[1:])

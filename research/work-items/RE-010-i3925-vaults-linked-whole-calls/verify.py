"""RE-010 #3925. Vaults of node #115 with linked orders and trigger orders.

Interprets orders, the links between them and the vault actions on persistent
state and writes the target's lines to src/hl-node/tests/data/vault_linked_115.tsv.

  python3 -B verify.py          # check the vectors and records
  python3 -B verify.py --sweep  # also invert every executed branch of six functions
  --save                        # rewrite the vectors and records
"""
import importlib.util,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import linked,linked_scenarios as scenarios
spec=importlib.util.spec_from_file_location("trading_verify",HERE.parent/"RE-010-i3925-vaults-trading-whole-calls/verify.py")
trading=importlib.util.module_from_spec(spec); sys.modules[spec.name]=trading; spec.loader.exec_module(trading)
ROOT=HERE.parents[2]
VECTORS=ROOT/"src/hl-node/tests/data/vault_linked_115.tsv"
# The withdrawal handler, the list of its orders, the cancellation and the removal of links.
SWEPT=(0x2c3f5e0,0x233c1b0,0x23cdb30,0x23ce3e0,0x22bb2f0,0x23e0a30)

def run(image,case,*args,**kw): return trading.run(image,case,*args,World=linked.World,**kw)

if __name__=="__main__": trading.main(HERE,VECTORS,scenarios,SWEPT,linked.World)

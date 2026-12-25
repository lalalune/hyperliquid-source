"""RE-010 #3925. Vaults of node #115 with isolated positions in three markets.

Interprets orders, updateLeverage, updateIsolatedMargin and the vault actions on
persistent state and writes the target's lines to
src/hl-node/tests/data/vault_isolated_115.tsv.

  python3 -B verify.py          # check the vectors and records
  python3 -B verify.py --sweep  # also invert every executed branch of seven functions
  --save                        # rewrite the vectors and records
"""
import importlib.util,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import markets,market_scenarios as scenarios
spec=importlib.util.spec_from_file_location("trading_verify",HERE.parent/"RE-010-i3925-vaults-trading-whole-calls/verify.py")
trading=importlib.util.module_from_spec(spec); sys.modules[spec.name]=trading; spec.loader.exec_module(trading)
ROOT=HERE.parents[2]
VECTORS=ROOT/"src/hl-node/tests/data/vault_isolated_115.tsv"
# Those of the trading packet, then the value of an account in open positions.
SWEPT=(*trading.SWEPT,0x44a9430)

def run(image,case,*args,**kw): return trading.run(image,case,*args,World=markets.World,**kw)

if __name__=="__main__": trading.main(HERE,VECTORS,scenarios,SWEPT,markets.World)

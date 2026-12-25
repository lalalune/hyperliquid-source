"""RE-011 #3922: .eh_frame data windows of evm-rpc functions from rebuilt unwind records.

MIT. This runs RE-002-node115-unwind-data-windows/register.py (its filling, checks and outputs, unchanged)
on the records that extract.py kept from the evm-rpc harness builds, with this packet as its home:

  records   extract/*.json of this packet
  shard     research/data-windows/evm-rpc-unwind-eh-frame.json (FDEs; exception tables are kept in
            lsda.bin and checked, not registered, as in RE-002)
  ids       node115-unwind-evmrpc-fde-<address>

The filled fields (CIE pointer P-C, pc_begin S-P, LSDA pointer L-P) are computed from addresses of the
node: C is the node CIE with the compiled CIE content and personality, S the start of the registered
.text window, L read from the node FDE (so that field only repeats the node). Everything else is
compiled bytes. Arguments as for the RE-002 script: none (build), --check, --refresh-owners.
"""
import importlib.util
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.dont_write_bytecode = True
SPEC = importlib.util.spec_from_file_location("unwind_register", ROOT / "research/work-items/RE-002-node115-unwind-data-windows/register.py")
R = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(R)
R.HERE = HERE
R.EXTRACT = HERE / "extract"
R.PACKET = "research/work-items/" + HERE.name
R.SHARDS = {".eh_frame": "research/data-windows/evm-rpc-unwind-eh-frame.json",
            ".gcc_except_table": "research/data-windows/evm-rpc-unwind-gcc-except-table.json"}
R.TAGS = {".eh_frame": "evmrpc-fde", ".gcc_except_table": "evmrpc-lsda"}

if __name__ == "__main__":
    R.main()

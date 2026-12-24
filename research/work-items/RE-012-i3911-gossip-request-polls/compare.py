#!/usr/bin/env python3
"""Compare two gossip RPC request polls and the exchange drop with node #115 (static only).

Usage: python3 -B compare.py BUILD BUILD [--write] [--register]
Each BUILD is a target directory made by build.sh. The measurement and its controls come from
RE-012-i3911-gossip-exchange-poll/compare.py. Nothing is linked or run.
"""
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location('poll', HERE.parent / 'RE-012-i3911-gossip-exchange-poll/compare.py')
poll = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(poll)
SYMBOL = (r'^_ZN4user17gossip_rpc_client18gossip_rpc_request28_\$u7b\$\$u7b\$closure\$u7d\$\$u7d\$17h'
          r'[0-9a-f]{16}E(\.llvm\.\d+)?$')
poll.HERE = poll.drops.HERE = HERE
poll.FUNCS = poll.drops.FUNCS = [
    dict(key='request-near', start=0x2ae0100, size=2071, label='Gossip RPC request poll, timeout setup inlined',
         dependency=None, symbol=SYMBOL),
    dict(key='request-far', start=0x2cb1eb0, size=1715, label='Gossip RPC request poll, timeout setup called',
         dependency=None, symbol=SYMBOL),
    dict(key='exchange', start=0x2c8a330, size=711, label='Gossip RPC exchange future drop, retry drop inlined',
         dependency=None, symbol=poll.DROP + r'user\.\.gossip_rpc_client\.\.exchange\.\.' + poll.END),
]

if __name__ == '__main__':
    poll.main()

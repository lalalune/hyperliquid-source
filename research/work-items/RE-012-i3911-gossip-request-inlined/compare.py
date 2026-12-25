#!/usr/bin/env python3
"""Compare the gossip RPC request poll that contains the whole exchange with node #115 (static only).

Usage: python3 -B compare.py BUILD BUILD [--write] [--register]
Each BUILD is a target directory made by build.sh. The measurement and its controls come from
RE-012-i3911-gossip-exchange-poll/compare.py. Nothing is linked or run.
"""
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location('request', HERE.parent / 'RE-012-i3911-gossip-request-polls/compare.py')
request = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(request)
poll = request.poll
poll.HERE = poll.drops.HERE = HERE
poll.FUNCS = poll.drops.FUNCS = [
    dict(key='request-whole', start=0x5a6a640, size=6506, label='Gossip RPC request poll with the exchange inlined',
         dependency=None, symbol=request.SYMBOL),
]

if __name__ == '__main__':
    poll.main()

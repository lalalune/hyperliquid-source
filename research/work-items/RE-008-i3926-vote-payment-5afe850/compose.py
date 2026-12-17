"""Substitute the recovered payload in a scratch batch-31 library."""
from pathlib import Path
import sys

lib = Path(sys.argv[1]) / 'stage/harness/src/lib.rs'
source = lib.read_text()
payload = Path(__file__).with_name('payload.rs').read_text()
types = payload[payload.index('struct AccountBytes'):payload.index('fn main()')]
types = types.replace('struct VotePayment', 'pub struct UserUsd')
types = types.replace('to_hex_raw(', 'base_l1map::to_hex_raw(')
start = source.index('pub struct UserUsd')
end = source.index('#[repr(u32)]\npub enum Tag134', start)
lib.write_text(source[:start] + types + source[end:])

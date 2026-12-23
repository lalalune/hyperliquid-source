#!/usr/bin/env python3
"""Name the third and fourth TwapState fields t and n, as the #115 reader 0x196e3a0 spells them (staged copy only)."""
import sys
path = sys.argv[1] + '/l/src/book.rs'
text = open(path).read()
old = 'pub n: u64, pub t: Time, pub e: M::Sz, pub E: Ntl, pub S: u64 }'
assert text.count(old) == 1
open(path, 'w').write(text.replace(old, 'pub t: u64, pub n: Time, pub e: M::Sz, pub E: Ntl, pub S: u64 }'))

#!/usr/bin/env python3
"""Reproduce the one rejected prediction without using the measured field."""
from predict import HERE,Plan,check,sha
from elftools.elf.elffile import ELFFile
import json
from image import TARGET


if __name__=='__main__':
    x=Plan(initial=True)
    files=x.freeze()
    p=files['prediction.json']
    b=files['placed.bin']
    print('rejected prediction',sha(p),sha(b))
    check(sha(p)=='617f55dd607e531db8702444bfa278b1308dd12d182c60cbbd14029dcae4751c' and
          sha(b)=='d6f22dae4596af2f653594b3938ac6b27c0e40363991e6fd0a59af2d7fea09b9',
          'first hypothesis changed')
    with TARGET.open('rb') as f:
        t=ELFFile(f).get_section_by_name('.text')
        text,base=t.data(),t['sh_addr']
    positions=[]
    for r in json.loads(p)['records']:
        v,o,n=r['start'],r['source_offset'],r['size']
        actual=text[v-base:v-base+n]
        check(len(actual)==n,'comparison span')
        positions.extend((v,i) for i in range(n) if b[o+i]!=actual[i])
    check(len(positions)==2 and all(v==0x150bad0 and 174<=i<178 for v,i in positions),
          'unexpected mismatch')
    print('1 of 105 predictions rejected, unequal sites',[(hex(v),hex(i)) for v,i in positions])
    print('compiler-only io::Error match',hex(x.fields[0x150bad0,174]['destination']))

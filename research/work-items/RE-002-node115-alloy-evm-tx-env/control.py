#!/usr/bin/env python3
"""Control for offline.log: compare the functions of another build of this probe with the seven windows.

Usage: python3 control.py DIR, where DIR is the target directory of rebuild.py --build run in a copy of this packet
whose Cargo.toml drops the alloy-evm features.
"""
from pathlib import Path
import importlib.util,sys
spec=importlib.util.spec_from_file_location("p",Path(__file__).resolve().parent/"rebuild.py"); p=importlib.util.module_from_spec(spec); spec.loader.exec_module(p)
built=p.functions(sys.argv[1]); t=p.insert.Target()
want={"fold":[0x143f000],"from_recovered_tx":[0x143f8f0,0x14400b0,0x143fc50,0x14404d0,0x1440a60],"recover_signer_unchecked":[0x1436380]}
for name in sorted(built):
    k=p.kind(name); code,rows,table=p.rows.describe(built[name])
    for s in want.get(k,[]):
        try: p.compare(t,s,code,rows,table); print(k,hex(s),len(code),"equal")
        except (KeyError,ValueError) as e:
            if len(code)==len(t.body(s)): print(k,hex(s),len(code),"rejected",str(e)[:80])
    if k=="fold" or k=="recover_signer_unchecked": print("built",k,len(code))

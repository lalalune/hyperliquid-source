"""Replay all direct non-growth failures with boundary-sized titles."""
import contextlib
import io
from pathlib import Path
import runpy

with contextlib.redirect_stdout(io.StringIO()):
    p = runpy.run_path(str(Path(__file__).resolve().parents[1]/"proposal-record/probe.py"))
run, m, image = p["run"], p["m"], p["image"]
for a,b in p["r"].fde_rows(image,[p["BODY"]]).values():
    print(hex(a),hex(b),p["hashlib"].sha256(image.code(a,b-a)).hexdigest())
for site in [0x241d5a9,0x241d5e7,0x241d669]:
    print(hex(site),image.code(site,18).hex())
for mode in (0,1):
    for size in (0,31,32,255,256):
        case = mode, 3, size, 2**64-1
        wire, _, trace = run(m,*case,0)
        print("wire",mode,size,wire.hex())
        for i,(callee,n) in enumerate(trace,1):
            partial, status, calls = run(m,*case,0,i)
            assert partial == wire[:n-3] and calls == trace[:i]
            assert run(m,*case,2000,i) == (partial,status,calls)
            print("stop",mode,size,i,hex(callee),len(partial),status.hex())
for site in (0x241d5b1,0x241d5ef,0x241d66c):
    changed = p["Proposal"](image,{site:image.code(site,1)[0]^(1 if site == 0x241d66c else 3)})
    i = 4 if site != 0x241d5ef else 6
    assert run(changed,*case,0,i) != run(m,*case,0,i)
    print("detected",hex(site))

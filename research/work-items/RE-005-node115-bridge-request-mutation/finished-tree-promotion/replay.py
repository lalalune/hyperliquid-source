"""RE-005 #3917. Static target and owned Rust only."""
import contextlib
import hashlib
import io
import runpy
import subprocess
from pathlib import Path

if not __debug__:
    raise SystemExit("assertions required")
base = Path(__file__).resolve().parent.parent
with contextlib.redirect_stdout(io.StringIO()) as log:
    ctx = runpy.run_path(str(base / "finished-ring-growth/replay.py"))
print("growth and caller replay passed")
print(*log.getvalue().splitlines()[:8], sep="\n")
image, decoder, records = (ctx[k] for k in ("image", "decoder", "records"))
print("Linux x86-64 #115", hashlib.sha256(image).hexdigest())
records("-Wr", "00000000064e9218  0000000000000008 R_X86_64_RELATIVE                         36f06c0",
        "00000000064dfb50  0000000c00000006 R_X86_64_GLOB_DAT")
ranges = [(0x44d7b10, 0x44d7f07), (0x3ce0ac0, 0x3ce1074), (0x388e480, 0x388e629),
          (0x3dcc650, 0x3dcc91e), (0x35997e0, 0x3599db3), (0x3655ac0, 0x3655ce2),
          (0x37072c0, 0x370740b), (0x35158a0, 0x35165e2), (0x36f06c0, 0x36f07c6)]
records("-wf", *(f"pc={a:016x}..{b:016x}" for a,b in ranges))
ops = {}
for a,b in ranges:
    raw = image[a-4096:b-4096]
    print(hex(a), b-a, hashlib.sha256(raw).hexdigest())
    for i in decoder.disasm(raw,a):
        ops[i.address] = i
        if (a == 0x44d7b10 and i.address < 0x44d7ec0) or a in (0x35158a0,0x36f06c0):
            continue
        print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str or "-")
    assert i.address+i.size == b

def check(code):
    for va,dst in [(0x44d7edd,0x3ce0ac0),(0x3ce0cb6,0x388e480),(0x388e4ac,0x3dcc650),
                   (0x388e55c,0x35997e0),(0x3599988,0x3655ac0),(0x3ce0fbd,0x37072c0),
                   (0x370731d,0x35158a0)]:
        assert code[va].mnemonic == "call" and code[va].op_str == hex(dst)
    for va,slot in [(0x388e5f1,0x64e9218),(0x3ce0e72,0x64dfb50)]:
        assert va+code[va].size+code[va].disp == slot
    assert code[0x3ce0c69].op_str == "rsi, 0x40"
    assert code[0x3ce0c6d].mnemonic == "setae"
    assert code[0x3ce0c74].mnemonic == "je"
    assert code[0x3ce0ed6].op_str == "edx, 0x14"
    assert code[0x3ce0eb9].mnemonic == "seta"
    assert code[0x3ce0ebe].op_str == "r15, 0xc"
    assert code[0x3ce0f34].disp == 0x1f0
    assert code[0x37073bc].disp == 16
    assert code[0x3ce0fe8].op_str == "dword ptr [rax], 0"

check(ops)
for va,offset in [(0x3ce0cb6,1),(0x388e55c,1),(0x388e5f1,2),(0x3ce0c69,-1),
                  (0x3ce0c6d,2),(0x3ce0c74,1),(0x3ce0ed6,1),(0x3ce0eb9,1),
                  (0x3ce0ebe,-1),(0x3ce0f34,4),(0x37073bc,-1),(0x3ce0fe8,-1)]:
    raw = bytearray(ops[va].bytes)
    raw[offset] ^= 1
    try:
        check({**ops,va:next(decoder.disasm(raw,va))})
    except AssertionError:
        print("rejected",hex(va),raw.hex())
    else:
        raise AssertionError(hex(va))
for profile in [[], ["--release"]]:
    args = ["cargo","+1.95.0","test","--offline","--locked","--manifest-path",
            "src/bridge/Cargo.toml",*profile,"--","--test-threads=1","--nocapture"]
    print(*args)
    output = subprocess.check_output(args,text=True)
    assert "promotion cases 12480" in output and "conversion promote Ok(()) (1, 1, 65)" in output
    for line in output.splitlines():
        if any(k in line for k in ["promotion cases","conversion promote","test result:","87360"]):
            print(line.split("; finished")[0])

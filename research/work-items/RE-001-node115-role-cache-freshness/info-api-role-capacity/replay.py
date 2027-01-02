from hashlib import sha256
from pathlib import Path
from struct import unpack_from
from subprocess import check_output, run, PIPE
from tempfile import TemporaryDirectory
import re
import sys

node = Path("artifacts/node/115/hl-node")
b = node.read_bytes()
digest = sha256(b).hexdigest()
if not (__debug__ and digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
    raise AssertionError()
print("RE-012 #3921 Linux x86-64 #115", digest, sys.version.split()[0])
for tool in ("objdump", "rustc"):
    print(check_output([tool, "--version"], text=True).splitlines()[0])
index = Path("work/index/node-115-fde.tsv").read_text().splitlines()
for lo, hi in [(0x2aeaef0,0x2af0654),(0x2cb6500,0x2cbbbdf),(0x25055d0,0x2505b68),
               (0x24a5d60,0x24a5e7d),(0x24a5e80,0x24a619c),(0x2a5d0f0,0x2a5d696)]:
    row, = [r for r in index if r.startswith(f"{lo:#x}\t{hi:#x}\t")]
    print(row)

def show(lo, hi):
    out = check_output(["objdump","-d","-Mintel","--insn-width=16",f"--start-address={lo}",
                        f"--stop-address={hi}",node], text=True)
    for line in out.splitlines():
        if line.startswith(" "):
            print(line.split(" <")[0].rstrip())

calls = [m.start()+4096 for m in re.compile(b"\xe8").finditer(b,0x1418300,0x63efa00)
         if m.start()+4101+unpack_from("<i", b, m.start()+1)[0] == 0x24a5d60]
if not (calls == [0x2aed824,0x2cb8e44]):
    raise AssertionError()
limits = set()
for va in calls:
    show(va-18, va+44)
    i = va-4096
    if not (b[i-10] == 0xbe and b[i+12:i+15] == b"\x48\x8d\x15"):
        raise AssertionError()
    label = va+19+unpack_from("<i",b,i+15)[0]
    length = unpack_from("<I",b,i+35)[0]
    if not (b[label:label+length] == b"info_handler_user_role_cache"):
        raise AssertionError()
    limit = unpack_from("<I",b,i-9)[0]
    limits.add(limit)
    print(hex(label),b[label:label+length],limit)
limit, = limits
for lo,hi in [(0x24a5d60,0x24a5e38),(0x25055fe,0x2505639),(0x250564e,0x2505654),
              (0x250597f,0x25059ce),(0x2aedbf6,0x2aedc17),(0x2cb91e0,0x2cb9201),
              (0x2a5d30d,0x2a5d32d),(0x24a5e80,0x24a5ece)]:
    show(lo,hi)

src = Path("src/info-api/src/role_cache.rs").read_text()
with TemporaryDirectory(dir="work") as tmp:
    root = Path(tmp)
    (root/"boundary.rs").write_bytes(Path(__file__).with_name("boundary.rs").read_bytes())
    for delta, expected in [(0,"verified"),(-1,"early eviction"),(1,"late eviction")]:
        altered = src if not delta else src.replace("2_000_000",str(limit+delta))
        (root/"role_cache.rs").write_text(altered)
        exe = root/"probe"
        check_output(["rustc","+1.95.0","--edition=2021","-O",root/"boundary.rs","-o",exe])
        result = run([exe,str(limit)],stdout=PIPE,stderr=PIPE,text=True)
        if not (result.returncode == (101 if delta else 0)):
            raise AssertionError()
        if not (expected in (result.stderr if delta else result.stdout)):
            raise AssertionError()
        print("delta",delta,"exit",result.returncode,expected if delta else result.stdout.strip())

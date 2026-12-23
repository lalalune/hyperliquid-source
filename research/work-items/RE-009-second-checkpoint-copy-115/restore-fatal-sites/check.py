"""Join ELF caller locations to offline Rust outcomes and follow the first cache call."""
import hashlib
import json
import re
import struct
import subprocess
import sys

sys.path.insert(0, "research/work-items/RE-009-node115-db-shard-guards")
from verify import SHA256, at, load_image

if not __debug__:
    raise SystemExit("assertions required")
image = load_image()
assert hashlib.sha256(image.blob).hexdigest() == SHA256
print("RE-009 #3910", SHA256)
rel = image.relative()
assert image.exact_fde(0x44681e0)[1] == 0x4468b62


def location(record):
    n, line, column = struct.unpack("<QII", at(image, record + 8, 16))
    assert at(image, rel[record], n) == b"db/src/db_home.rs"
    print(hex(record), at(image, record, 24).hex(), line, column)
    return line, column


home, live, backup, sidecar = map(location, (0x648b868, 0x648b8c0, 0x648b8f0, 0x648b920))
assert home == (286, 44)
for pc in (0x446827f, 0x4468546, 0x44687b4):
    insn = at(image, pc, 6)
    print(hex(pc), insn.hex(), "state 0x64f01d8")
    assert insn[:2] == b"\x8b\x05" and pc+6+struct.unpack_from("<i",insn,2)[0] == 0x64f01d8

cargo = ["cargo","test","--manifest-path","src/node115-db/Cargo.toml","--locked","--offline","--test","restore"]
for flags in ([], ["--release"]):
    cmd = cargo + flags + ["replay_distinguishes", "--", "--nocapture"]
    print(*cmd, flush=True)
    log = subprocess.check_output(cmd, text=True)
    print(log)
    expected = [live,live,backup,sidecar,backup]
    got = [tuple(map(int,p)) for p in re.findall(r"-> \((\d+), (\d+)\)",log)]
    assert got == expected
    for k in range(5):
        corrupted = expected.copy()
        corrupted[k] = home
        assert got != corrupted

# Debug linkage only. Follow the indirect call, Fn thunk and LazyLock address.
def output(*args):
    return subprocess.check_output(args, text=True).splitlines()


exe, = [f["executable"] for f in map(json.loads,output(*cargo,"--no-run","--message-format=json"))
        if f.get("executable") and f["target"]["name"]=="restore"]
symbols = {}
for line in output("nm","-SC",exe):
    fields = line.split(maxsplit=3)
    if len(fields)==4 and fields[2] in "tTdD":
        symbols[int(fields[0],16)] = (fields[3],int(fields[1],16))
slots = {}
for line in output("readelf","-rW",exe):
    f = line.split()
    if len(f)==4 and f[2]=="R_X86_64_RELATIVE":
        slots[int(f[0],16)]=int(f[3],16)
name = "node115_db::db_home::DbHome::prepare_evm_restore_command"
pc, = [x for x in symbols if symbols[x][0]==name]
for dest in ["node115_restore_copy::prepare_first_copy_with_mode",
             "core::ops::function::Fn::call",
             "node115_db::owned_db_home::directory::OwnedDbDir::initialize_build_mode",
             "node115_db::owned_db_home::directory::BUILD_MODE"]:
    name,size = symbols[pc]
    print(hex(pc),name)
    lines = output("objdump","-d","-Mintel","--start-address="+hex(pc),
                   "--stop-address="+hex(pc+size),exe)
    for idx,line in enumerate(lines):
        if "rip+" not in line or "#" not in line:
            continue
        addr = int(line.split("#")[1].split()[0],16)
        target = addr if "lea " in line else slots[addr]
        if symbols.get(target,("",))[0] == dest:
            print(line.split(" <")[0], "=>",hex(target))
            if dest=="core::ops::function::Fn::call":
                call = next(x for x in lines[idx+1:] if "call " in x)
                assert call.endswith("call   rax")
                print(call)
            pc = target
            break
    else:
        raise AssertionError(dest)
print(hex(pc),symbols[pc][0])

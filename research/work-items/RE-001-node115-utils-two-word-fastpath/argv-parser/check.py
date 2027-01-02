"""RE-001 #3929. Run from repository root with python3 -B."""
import hashlib
import json
from pathlib import Path
import runpy
import struct
import subprocess

import capstone

root = Path("research/work-items")
here = Path(__file__).resolve().parent
prior = runpy.run_path(str(root/"RE-001-node115-l1map-pairs/rebuild.py"))
lib = runpy.run_path(str(root/"RE-002-node115-clap-alloc-roles-link/rebuild.py"))
image = Path("artifacts/node/115/hl-node").read_bytes()
sha = lambda b: hashlib.sha256(b).hexdigest()
if not (__debug__ and sha(image) == lib["TARGET"]):
    raise AssertionError()
rel = prior["PREV"]["relative_relocations"](image)
dirs = [Path(f"work/audit-clap-{i}/target/release") for i in (1, 2)]
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
windows = {w["start"]: w for w in json.loads(Path("research/byte-windows.json").read_bytes())["windows"]}


def native(a, n):
    return image[a-4096:a-4096+n]


def extents(expected):
    for line in subprocess.check_output(["readelf", "-wf", "artifacts/node/115/hl-node"]).decode().splitlines():
        if " FDE " in line:
            a, z = (int(k, 16) for k in line.split("pc=")[1].split()[0].split(".."))
            if a in expected:
                if not (expected.pop(a) == z):
                    raise AssertionError()
                print(line, sha(native(a, z-a)))
    if not (not expected):
        raise AssertionError(expected)


def rebuilt(d):
    syms = {}
    for path in sorted((d/"deps").glob("w5_cli*.w5_cli*-cgu.??.rcgu.o")):
        o = prior["NAME"]["Object"](path.read_bytes())
        for s in o.syms:
            if s[4] and ("11instantiate17h" in s[0] or "get_matches_from_safe_borrow17h" in s[0]
                         or "16get_matches_with17h" in s[0]):
                syms[s[0]] = o.symbol_bytes(s), lib["relocations"](o, s)
    return syms


def run():
    print(sha(image), sha((here/"probe.rs").read_bytes()))
    logs = [subprocess.check_output([d/"w5_cli_chrono_rayon_rdb"]) for d in dirs]
    if not (logs[0] == logs[1] and len(logs[0].splitlines()) == 48):
        raise AssertionError()
    print(logs[0].decode(), end="")
    syms = rebuilt(dirs[0])
    if not (syms == rebuilt(dirs[1])):
        raise AssertionError()
    wrapper, = [n for n in syms if "instantiate" in n]
    entry = syms[wrapper][1][1][3]
    raw, fields = syms[entry]
    parser, = [n for _,_,_,n in fields if "16get_matches_with" in n]
    a, parse = 0x165dfb0, 0x1630c90
    bounds = {0x165de90:0x165dfaa, a:0x165e513, parse:0x16352c2}
    for addr, symbol in [(a, entry), (parse, parser)]:
        code = syms[symbol][0]
        size = bounds[addr]-addr
        if not (len(code) != size):
            raise AssertionError()
        print(json.dumps(dict(va=hex(addr), size=size, dependency="clap", symbol=symbol,
                              compiler_size=len(code), compiler_sha256=sha(code),
                              result="different extents", target_sha256=sha(image))))
    sequence = [0x64e1b98, 0x64e1cd0, 0x64e1ce0, 0x64e1ce8, 0x64e1b98,
                0x64e0938, 0x64df498, 0x64df480, 0x64df508, 0x64dfca8, 0x64df498,
                0x64df480, 0x64df508, 0x64df4a0, 0x64df4a0, 0x64df4a0, parse]
    for dest in [0x166abb0, 0x1635410, 0x1635ac0, 0x1635e30, 0x5cab560, 0x16815e0]:
        w = windows[dest]
        src = w["source"]
        n = w["end"]-dest
        off = src["offset"]
        code = Path(src["path"]).read_bytes()[off:off+n]
        if not (code == native(dest,n) and sha(code) == src["body_sha256"]):
            raise AssertionError()
        print(hex(dest), w["label"], sha(code))
        bounds[dest] = w["end"]
    extents(bounds)
    for index, bit in [(22,14),(39,36)]:
        table = 0x46d124
        dest = table+struct.unpack_from("<i",image,table+index*4)[0]
        ops = list(md.disasm(native(dest,10),dest))[:3]
        if not ([(i.mnemonic,i.op_str) for i in ops] == [
            ("shr", ("eax" if bit==14 else "rax")+f", 0x{bit:x}"),("and","al, 1"),("ret","")]):
            raise AssertionError()
        print(index, hex(dest), bit, b"".join(i.bytes for i in ops).hex())
    checks = {0x165e07b:"esi, 0x16",0x165e088:"0x165e245",0x165e09c:"rcx, [rax + 0x18]",
              0x165e0bd:"byte ptr [rdx], 0x2f",0x165e0f6:"byte ptr [rsp + 0x70], 9",
              0x165e0fb:"0x165e230",0x165e179:"dword ptr [rsp + 0x20], 1",
              0x165e189:"qword ptr [r14 + 0x38], rbp",0x165e191:"0x165e21e",
              0x165e212:"qword ptr [r14 + 0x38], r13",0x165e216:"qword ptr [r14 + 0x40], rax",
              0x165e21a:"qword ptr [r14 + 0x48], r13",0x165e245:"qword ptr [rsp + 0x88], r15"}
    sites = []
    for start, end in [(0x165deb4,0x165ded1),(a,0x165e270)]:
        for i in md.disasm(native(start,end-start),start):
            print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
            if i.address in checks:
                if not (i.op_str == checks.pop(i.address)):
                    raise AssertionError()
            if i.mnemonic == "call":
                sites.append(i.address+i.size+struct.unpack("<i",i.bytes[-4:])[0])
        if not (i.address+i.size == end):
            raise AssertionError()
    if not (not checks and sites == [0x64e1290,a]+sequence and rel[sites[0]] == 0x5c9a530):
        raise AssertionError()
    if not ([rel.get(s,s) for s in sequence] == [
        0x166abb0,0x1635410,0x1635ac0,0x1635e30,0x166abb0,0x5cab560,
        0x141e264,0x6355830,0x64df508,0x16815e0,0x141e264,0x6355830,
        0x64df508,0x635de30,0x635de30,0x635de30,parse]):
        raise AssertionError()
    memcpy, = [x for x in subprocess.check_output(["readelf","-rW","artifacts/node/115/hl-node"]).decode().splitlines()
               if x.startswith("00000000064df508 ")]
    if not ("GLOB_DAT" in memcpy and "memcpy@" in memcpy):
        raise AssertionError()
    print(memcpy)
    names = {0x64e1b98:"AppFlags6is_set",0x64e1cd0:"propagate_globals",
             0x64e1ce0:"propagate_settings",0x64e1ce8:"derive_display_order",
             0x64e0938:"9next_back",0x64df498:"handle_error",0x64df480:"_rjem_malloc",
             0x64df508:"memcpy",0x64dfca8:"9from_utf8",0x64df4a0:"_rjem_sdallocx",parse:parser}
    for off,kind,add,name in fields:
        if name == parser:
            break
    calls = [(i,n) for i,k,_,n in fields if i<=off and k in (4,9)]
    extra, = [(i,n) for i,n in calls if "FnOnce" in n]
    print("compiler-only call before matcher", extra)
    calls.remove(extra)
    def matches(order):
        return all(names[s] in n for s,(_,n) in zip(order,calls,strict=True))
    if not (matches(sequence)):
        raise AssertionError()
    for j in range(1,len(sequence)):
        bad = sequence.copy()
        bad[j-1],bad[j] = bad[j],bad[j-1]
        if not (matches(bad) == (sequence[j-1] == sequence[j])):
            raise AssertionError()
    for s,(i,n) in zip(sequence,calls):
        print(hex(s),hex(rel.get(s,s)),i,n)
    print("17 ordered calls, distinct adjacent swaps rejected")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    run()

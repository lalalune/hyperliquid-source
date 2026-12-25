# SPDX-License-Identifier: MIT
"""Static #115 exchangeStatus evidence + offline source comparison. Run from repo root."""
import bisect, calendar, hashlib, json, mmap, struct, subprocess, sys
from datetime import date
from pathlib import Path
import capstone

if not __debug__:
    sys.exit("checks require normal Python")
sys.path.insert(0, "tools")
from fde_extents import parse_cie

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NODE = Path("artifacts/node/115/hl-node")
sha = lambda data: hashlib.sha256(data).hexdigest()
out = Path("work/i11361-pair-a")
exe = out / "target/debug/exchange-status-probe"
with NODE.open("rb") as f:
    elf = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
assert sha(elf) == TARGET
print("RE-012-node115-i11361-pair-a #115", TARGET)
print("Python", sys.version.split()[0], "Capstone", capstone.__version__, "x86-64 Intel")
raw = (out / "trace.txt").open("w")
def log(*args):
    print(*args, file=raw)

log("Linux x86-64 #115", TARGET, "ELF VA, exclusive FDE end")
# Digest-specific ELF mappings. Bound each slice by the actual PC-relative FDE.
sections = subprocess.check_output(["readelf", "-WS", NODE], text=True)
for name, va, off in [(".text", 0x1419300, 0x1418300), (".eh_frame_hdr", 0xb9ea40, 0xb9ea40),
                       (".eh_frame", 0xca6ed8, 0xca6ed8), (".rodata", 0x430400, 0x430400),
                       (".rela.dyn", 0x6be8, 0x6be8)]:
    line, = [s for s in sections.splitlines() if name in s.split()]
    assert f"{va:016x} {off:06x}" in line
    log(line.strip())
H = 0xb9ea40
u32 = lambda p: struct.unpack_from("<I", elf, p)[0]
i32 = lambda p: struct.unpack_from("<i", elf, p)[0]
assert elf[H:H+4] == bytes.fromhex("011b033b")
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
ins, frames = {}, {}
def trace(entry, spans):
    index = bisect.bisect_left(range(u32(H+8)), entry, key=lambda n: H+i32(H+12+n*8))
    row = H+12+index*8
    assert H+i32(row) == entry
    fde = H+i32(row+4)
    cie = fde+4-u32(fde+4)
    assert 0xca6ed8 <= cie < fde < 0x1418254
    assert parse_cie(elf, cie, cie+8, cie+4+u32(cie), 0, 0)["fde_encoding"] == 0x1b
    assert entry == fde+8+i32(fde+8)
    end = entry+i32(fde+12)
    body = elf[entry-4096:end-4096]
    frames[entry] = end, sha(body)
    log(f"\nFDE {fde:#x} CIE {cie:#x} {entry:#x}..{end:#x}", sha(body))
    # Singletons and inclusive pairs of instruction starts, decoded from FDE entry.
    ranges = [tuple(int(x,16) for x in pair.split("-")) for pair in spans.split()]
    for va, n, op, args in md.disasm_lite(body, entry):
        if any(r[0] <= va <= r[-1] for r in ranges):
            ins[va] = f"{op} {args}".strip()
            log(f"{va:08x} {elf[va-4096:va-4096+n].hex():<22} {ins[va]}")
    assert all(v in ins and entry <= v < end for r in ranges for v in r)

trace(0x2fd7260, "2fd7444 2fd78b0-2fd78bf 2fd7f0b-2fd7f63 2fddec6-2fddee3 2fe4e9c-2fe4eb1")
trace(0x3c2e860, "3c2e8a7-3c2e8aa 3c2ec6a 3c2efff-3c2f00a 3c2f090-3c2f0a5")
trace(0x5480950, "54809c1 5480aa0-5480ac7 5481032-548104b")
trace(0x5481900, "5481971 5481a50-5481a77 5481fe2-5481ffb")
trace(0x4d93030, "4d93040 4d93111-4d93145 4d93238-4d93278")
trace(0x5676bd0, "5676c06-5676c12")
trace(0x2744200, "2744203-274421f 27446e0-27446fe 2744aec-2744af4")
trace(0x273bf30, "273bf5f-273bf6d 273db07 273db7a-273db96")
trace(0x29738e0, "2973988-2973996 29764a8-29764d3 29741b5-29741d2 297501c-2975057 2975bed-2975c19")
trace(0x297e1b0, "297e214-297e25a 297e29f-297e2b1")
trace(0x2978900, "2978949-297895d")
trace(0x29d8a30, "29d8aa9 29d92b2")
trace(0x2a42a60, "2a42a79-2a42a7c 2a42a99-2a42ad6 2a42b48-2a42b96 2a42bf3-2a42bfb 2a42c71-2a42c9d 2a42d7f-2a42dc3 2a42e65-2a42e7e 2a42eba-2a42ecc 2a42f62-2a42f78")
trace(0x2b7c760, "2b7c783-2b7c7cf 2b7c803-2b7c806 2b7c837-2b7c875 2b7c8a1-2b7c927 2b7c95f-2b7c962 2b7c99b-2b7c9d8")
trace(0x3d5c9b0, "3d5c9ba-3d5c9f2")
trace(0x5307510, "5307569-5307599")
trace(0x2f00c30, "2f00c42-2f00c60 2f00ec1-2f00ee6")
trace(0x2eff8a0, "2eff8ee-2eff8f1")
trace(0x2f06da0, "2f06dc0 2f06dd7-2f06e14 2f06e43")
trace(0x2ebfeb0, "2ebff59-2ebff91")
trace(0x2eca910, "2eca935-2eca99f")
trace(0x2ebf720, "2ebf7a7 2ebf7be 2ebf7cc")

log("\nSelected registry entries")
registered = {0x5480950, 0x5481900, 0x29738e0, 0x2b7c760, 0x2eff8a0, 0x2f06da0}
for group in ("abci", "exchange", "info-api"):
    path = Path(f"research/byte-windows/fp-{group}.json")
    for w in json.loads(path.read_bytes())["windows"]:
        if w["start"] in registered:
            assert w["target"] == "node115" and frames[w["start"]] == (w["end"], w["target_body_sha256"])
            log(path, w["id"])
            registered.remove(w["start"])
assert not registered
log("\nXrefs")
def rip(va):
    return va+7+i32(va+3-4096)  # selected seven-byte RIP-relative LEA/MOV
for at, idx, dest in [(0x2744211,14-4,0x27446e0), (0x273bf5f,10,0x273db07),
                      (0x2fd7444,16,0x2fd7f0b), (0x2973988,10,0x29764a8), (0x2f00c52,11,0x2f00ec1)]:
    base = rip(at)
    slot = base+idx*4
    assert base+i32(slot) == dest
    log(f"{base:#x}[{idx}] {slot:#x}", elf[slot:slot+4].hex(), "->", hex(dest))
rel = {a: v for a, k, v in struct.iter_unpack("<QQq", elf[0x6be8:0x16a8b0]) if k == 8}
for slot, value in [(rip(0x29764c2)+24,0x297e1b0), (rip(0x297e214)+24,0x2978900),
                    (rip(0x2b7c8b8),0x3d5c9b0), (0x64e1158,0x1628bc0), (0x64e1160,0x162a760)]:
    assert rel[slot] == value
    log("RELATIVE", hex(slot), "->", hex(value))
memcpy, = [l for l in subprocess.check_output(["readelf","-Wr",NODE], text=True).splitlines()
           if l.startswith("00000000064df508 ")]
assert "memcpy@" in memcpy and rip(0x3c2ec6a) == 0x64df508
log(memcpy)
for at, dest in [(0x5480ac7,0x4d93030), (0x5481a77,0x4d93030), (0x548104b,0x5676bd0),
                 (0x5481ffb,0x5676bd0), (0x2978949,0x29d8a30), (0x29d8aa9,0x2a42a60),
                 (0x29d92b2,0x2a42a60), (0x2a42b62,0x2b7c760), (0x2a42c80,0x2b7c760),
                 (0x2f00ede,0x2eff8a0), (0x2eff8f1,0x2f06da0), (0x2f06deb,0x2ebfeb0),
                 (0x2f06e14,0x2ebf720), (0x2ebff91,0x2eca910)]:
    assert ins[at] == f"call {dest:#x}"
def literal(at, expected):
    va = rip(at)
    data = elf[va:va+len(expected)]
    assert data == expected, hex(at)
    log(hex(at), "->", hex(va), data.hex(), repr(data))
    return data
for at in (0x2fdded4,0x5481039,0x5481fe9):
    literal(at, b"post_only_until_time")
for at in (0x5480aa0,0x5481a50):
    literal(at, b"ctx")
literal(0x273db7a,b"type")
request = literal(0x273db81,b"exchangeStatus")
literal(0x4d9311c,b"height")
literal(0x4d9323c,b"time")
literal(0x4d93264,b"prev_time")
key = literal(0x2f06dd7,b"specialStatuses").decode()
clock_key = literal(0x2f06e00,b"time").decode()
template = literal(0x2b7c8ce,b"\x05time=\xc0\x1d before post_only_until_time=\xc0\0")
prefix, between = template[1:6].decode(), template[8:-2].decode()
md.detail = True
def instruction(va):
    inst = next(md.disasm(elf[va-4096:va-4096+15], va))
    assert f"{inst.mnemonic} {inst.op_str}" == ins[va]
    return inst
def disp(va):
    return instruction(va).disp
def imm(va):
    return instruction(va).operands[-1].imm

assert request[:8] == imm(0x27446e0).to_bytes(8,"little")
assert request[6:] == imm(0x27446ed).to_bytes(8,"little")
assert ins[0x27446fe] == "je 0x2744aec" and imm(0x2744aec) == 10
assert ins[0x29741ba] == ins[0x297e230] == "call qword ptr [rax + 0x18]"
assert disp(0x2a42a99) == disp(0x2a42b8f) == disp(0x2a42d7f) == 0x6a8
assert disp(0x2a42b56) == disp(0x2a42c71) == 0xb00
assert ins[0x2a42ad0] == "lock cmpxchg qword ptr [r13], rcx"
assert ins[0x2a42db6] == "lock xadd qword ptr [rdi], rax"
assert imm(0x3c2efff) == 0xba0 and ins[0x3c2f00a] == "call r13"
decoded, compact, wide = map(disp, (0x2fe4ea3,0x3c2f097,0x2b7c792))
now, height = disp(0x2b7c78a), disp(0x4d93111)
assert decoded == disp(0x3c2f090) == disp(0x2fe4eb1)-4 == disp(0x3c2f09e)-8 == 0x2774
assert compact == disp(0x5481032) == disp(0x3c2f0a5)-8 == 0x4294
assert wide == disp(0x5481fe2) == disp(0x2b7c7a5)-4 == disp(0x2b7c7b8)-8 == 0x4e04
assert now == disp(0x4d93238) == disp(0x2b7c783)-8 == 0x60 and height == 0x28
assert [ins[v] for v in (0x2b7c798,0x2b7c7ab,0x2b7c7be,0x2b7c8a3)] == [
    "setl cl", "setb cl", "jb 0x2b7c8a9", "je 0x2b7c7c4"]
assert imm(0x2b7c90b) == 1 and imm(0x2ebff78).to_bytes(4,"little") == b"null"
assert imm(0x3d5c9cb) == 32 and imm(0x5307581) == 84 and imm(0x2975051) == 13
assert disp(0x2b7c875) == disp(0x2b7c9d8) == imm(0x2f06dfc) == 24
for a,b,v in [(0x2b7c7cf,0x2b7c927,13), (0x2b7c806,0x2b7c962,511),
              (0x2b7c83e,0x2b7c9a4,86400), (0x2b7c84a,0x2b7c9b0,0x431bde83),
              (0x2b7c851,0x2b7c9b7,50), (0x2b7c855,0x2b7c9bb,1000)]:
    assert imm(a) == imm(b) == v
for path, phrase in [
    ("hl-node/src/http_server.rs","InfoRequest::ExchangeStatus => exchange_status_json(None, eng.exchange_time_ms()),"),
    ("hl-node/src/engine.rs","pub fn exchange_time_ms(&self) -> u64 {\n        self.ledgers.replay.time_ms()"),
    ("info-api/src/handler.rs","self.snapshot.exchange_special_statuses.as_deref(),"),
    ("info-api/src/response/extended.rs","pub fn exchange_status_json(")]:
    src = Path("src") / path
    assert phrase in src.read_text()
    log(src,sha(src.read_bytes()),phrase)
raw.close()
print("PASS", len(frames), "FDEs,", len(ins), "selected instructions, six registry bindings")
print(f"deadline {decoded:#x} -> {compact:#x} corresponds to live {wide:#x}, clock {now:#x}")

# Synthetic civil inputs. Shift BCE dates by one full Gregorian cycle for datetime.
def words(y,m,d,s,n):
    yr = y if y > 0 else y+400
    jan = date(yr,1,1)
    flags = (jan.weekday()+5)%7+1 | (0 if calendar.isleap(y) else 8)
    return struct.pack("<iII", y<<13 | ((date(yr,m,d)-jan).days+1)<<4 | flags, s,n)

def civil(t):
    packed,s,n = t
    y = packed >> 13
    jan = date(y if y>0 else y+400,1,1)
    day = jan.toordinal()+((packed>>4)&511)-1
    dt = date.fromordinal(day)
    h,r = divmod(s,3600)
    minute,second = divmod(r,60)
    leap,frac = divmod(n,10**9)
    digits = 0 if not frac else 3 if frac%10**6 == 0 else 6 if frac%1000 == 0 else 9
    tail = ("."+f"{frac:09d}"[:digits]) if digits else ""
    text = f"{'-' if y<0 else ''}{abs(y):04d}-{dt.month:02d}-{dt.day:02d} {h:02d}:{minute:02d}:{second+leap:02d}{tail}"
    return text,day-(146097 if y<=0 else 0)-date(1970,1,1).toordinal()

def expected(live, fault=""):
    a = struct.unpack_from("<iII",live,now)
    b = struct.unpack_from("<iII",live,wide)
    active = a < b
    if fault == "inclusive": active = a <= b
    if fault == "unsigned_date": active = (a[0]%2**32,*a[1:]) < (b[0]%2**32,*b[1:])
    if fault == "truncate_first": active = (*a[:2],a[2]//10**6) < (*b[:2],b[2]//10**6)
    text,days = civil(a)
    end,_ = civil(b)
    if fault == "checkpoint_T": text = text.replace(" ","T")
    statuses = [prefix+text+between+end] if active else None
    ms = max(0, (days*86400+a[1])*1000 + ((a[2]*0x431bde83)>>50))
    return json.dumps({key:statuses,clock_key:ms},separators=(",",":"))

def run(image):
    return subprocess.check_output([exe],input=image).decode().rstrip("\n")

d = (2024,2,29)
base = words(*d,45296,123456789)
deadline = words(*d,45296,123456790)
cases = [
    ("one_ns_left",base,deadline), ("equal",deadline,deadline),
    ("one_ns_past",words(*d,45296,123456791),deadline),
    ("whole_second",words(*d,0,0),words(*d,1,0)),
    ("seconds_past",words(*d,1,0),words(*d,0,999999999)),
    ("fraction_widths",words(*d,45296,123000000),words(*d,45296,123456000)),
    ("ms_boundary",words(*d,45296,999999),words(*d,45296,1000000)),
    ("year_roll",words(2023,12,31,86399,999999999),words(2024,1,1,0,0)),
    ("date_past",words(2024,1,1,0,0),words(2023,12,31,86399,999999999)),
    ("pre_epoch",words(1969,12,31,86399,999999999),words(1970,1,1,0,0)),
    ("pre_epoch_past",words(1969,12,31,86399,1),words(1969,12,30,0,0)),
    ("epoch",words(1970,1,1,0,0),words(1970,1,1,0,0)),
    ("signed_date",words(-1,12,31,1,0),words(1,1,1,0,0)),
    ("leap_second",words(2016,12,31,86399,1123000000),words(2017,1,1,0,0)),
    ("century",words(2100,3,1,1,999999999),words(2100,2,28,86399,0)),
]
faults = dict.fromkeys(["inclusive","unsigned_date","truncate_first","checkpoint_T"],0)
mismatches = 0
with (out/"replies.jsonl").open("w") as log_file:
    def record(**row):
        print(json.dumps(row,separators=(",",":")),file=log_file)
    for name,a,b in cases:
        # Distinct views of one logical fixture, with adjacent valid decoys.
        src = bytearray(0x27a8)
        struct.pack_into("<Q",src,height,41)
        src[now:now+24] = a + words(1999,1,1,0,0)
        src[decoded:decoded+12] = b
        image = bytearray(0x42c8)
        image[:0xba0] = src[:0xba0]
        image[compact:compact+12] = src[decoded:decoded+12]
        image[compact-12:compact] = words(1900,1,1,0,0)
        image[compact+12:compact+24] = words(2200,1,1,0,0)
        live = bytearray(0x4e38)
        live[now:now+12], live[wide:wide+12] = a,b
        want = expected(live)
        old,status,body = run(image).split("\t")
        assert status == "200" and body == want,(name,status,body,want)
        assert old == json.dumps({key:None,clock_key:json.loads(want)[clock_key]},separators=(",",":"))
        mismatches += old != want
        for k in faults:
            faults[k] += expected(live,k) != body
        record(case=name,current=a.hex(),deadline=b.hex(),compact_sha256=sha(image),
               target_model=want,integrated_expression=old,source_http=int(status),source=body)
        if name == "one_ns_left":
            control = image.copy()
    for name,offset,value in [("stale_height",height,42), ("bad_flags",now,0),
                              ("missing_deadline",compact,0), ("bad_seconds",compact+4,86400),
                              ("bad_nanos",now+8,1000000000), ("short",0,0)]:
        bad = control.copy()
        if name == "short": bad.pop()
        elif name == "bad_flags": bad[now] ^= 1
        elif name == "missing_deadline": bad[compact:compact+12] = bytes(12)
        else: struct.pack_into("<I",bad,offset,value)
        result = run(bad)
        assert result == "unavailable",name
        record(control=name,compact_sha256=sha(bad),projection=result)
    # Both neighboring slots contain admissible clocks. Substitute them and prev_time
    # to show that a wrong offset can pass admission but fails the byte comparison.
    original_body = run(control).split("\t")[2]
    for dst,other in [(compact,compact-12),(compact,compact+12),(now,now+12)]:
        shifted = control.copy()
        shifted[dst:dst+12] = control[other:other+12]
        _,code,changed = run(shifted).split("\t")
        assert code == "200" and changed != original_body
        record(control=f"{dst:#x} from {other:#x}",compact_sha256=sha(shifted),source=changed)
assert faults == dict(inclusive=2,unsigned_date=1,truncate_first=2,checkpoint_T=8)
assert mismatches == 8
print(json.dumps(dict(cases=len(cases),integrated_mismatch=mismatches,projected_match=len(cases),
                      local_refusals=6,wrong_lane_mismatches=3,model_mutant_mismatches=faults),sort_keys=True))

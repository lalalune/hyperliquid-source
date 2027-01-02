"""Static operand projection, Linux #115. Execute only the independent Rust driver."""
import hashlib
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
import capstone as cs

node = 'artifacts/node/115/hl-node'
elf = Path(node).read_bytes()
digest = hashlib.sha256(elf).hexdigest()
if not (__debug__ and digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'):
    raise AssertionError()
print('RE-012 #3921 Linux x86-64 #115', digest)
print(sys.version.split()[0], cs.__version__, subprocess.check_output(['rustc','-V'], text=True).strip())
index = Path('work/index/node-115-fde.tsv').read_text().splitlines()
rela = subprocess.check_output(['readelf','-rW',node], text=True).splitlines()
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ops = {}
for begin, end in [(0x2969e50,0x296a38d),(0x162a9a0,0x162ab02),(0x16290d0,0x16292fc)]:
    row, = [x for x in index if x.startswith(f'{begin:#x}\t{end:#x}\t')]
    print(row)
    for ins in md.disasm(elf[begin-4096:end-4096],begin):
        ops[ins.address] = ins
        if begin == 0x162a9a0 or 0x296a11b <= ins.address < 0x296a25c:
            print(f'{ins.address:x}', ins.bytes.hex(), ins.mnemonic, ins.op_str or "-")
    if not (ins.address+ins.size == end):
        raise AssertionError()
for site, dest in [(0x296a150,0x162a9a0),(0x296a1c8,0x16290d0)]:
    call = ops[site]
    slot = site + call.size + call.disp
    row, = [x for x in rela if x.startswith(f'{slot:016x} ')]
    if not (call.mnemonic == 'call' and 'R_X86_64_RELATIVE' in row and int(row.split()[-1],16)==dest):
        raise AssertionError()
    print(row)

def imm(va):
    return ops[va].operands[-1].imm

delta = imm(0x296a146)
unit = imm(0x162a9c9)
day = imm(0x162aa6b)
threshold = imm(0x296a236)
if not ((delta,unit,day,threshold)==(120,10**9,86400,61)):
    raise AssertionError()
if not (imm(0x162aa0c) & 0xffffffff == 2**32-unit):
    raise AssertionError()
fallback = 0x296a20d + ops[0x296a206].disp
clock = struct.Struct('<iII')
maximum = clock.unpack_from(elf,fallback)
print('fallback',hex(fallback),elf[fallback:fallback+12].hex(),maximum)
# Only 0 or one day of excess is reachable. Check both caller guards and
# the multiply-high division for precisely those inputs.
for excess in (0,day):
    for site, limit, inclusive in [(0x296a15b,0x296a168,True),(0x296a17b,0x296a188,False)]:
        if not ((excess + imm(site)) % 2**64 >= imm(limit) % 2**64 + inclusive):
            raise AssertionError()
    if not ((excess * imm(0x296a1ae)) >> 77 == excess//day):
        raise AssertionError()

flags = elf[0x46be3b:0x46bfcb]
offset = elf[0x46bcaa:0x46be3b]
inputs, expected = bytearray(), bytearray()
old_errors = 0
for year in (-401,-1,0,99,399,1999,2024,262142):
    i = year % 400
    last = 365 + offset[i+1] - offset[i]
    for ordinal in (1,last):
        date = year*8192 + ordinal*16 + flags[i]
        following = date+16 if ordinal < last else (year+1)*8192+16+flags[(i+1)%400]
        for second in range(day) if year==2024 and ordinal==1 else range(day-delta-1,day):
            for nanos in ([0,unit-1,unit,2*unit-1] if second%60==59 else [7]):
                carry, sec = divmod(second+delta,day)
                expiry = (following if carry else date,sec,nanos-unit if nanos>=unit else nanos)
                if expiry[0] > maximum[0]:
                    expiry = maximum
                old_errors += (date+carry,sec,nanos) != expiry
                for now in [expiry, (expiry[0],expiry[1],expiry[2]-1) if expiry[2] else (date,second,0)]:
                    inputs.extend(clock.pack(date,second,nanos)+clock.pack(*now))
                    expected.extend(clock.pack(*expiry))
                    for count in (60,61):
                        retained = count if date==now[0] and second//3600==now[1]//3600 else 0
                        expected.append(255 if count>=threshold and expiry>now else retained)
print('clocks',len(inputs)//48,'old test stub incorrect expiries',old_errors)
with tempfile.TemporaryDirectory() as tmp:
    probe = Path(tmp)/'probe'
    subprocess.run(['rustc','--edition=2021','-O',str(Path(__file__).with_name('check.rs')),'-o',probe],check=True)
    result = subprocess.check_output([probe],input=inputs)
    if not (result == expected):
        raise AssertionError()
    print('expiry records',len(result)//14,'decisions',len(result)//7,'zero mismatches',hashlib.sha256(result).hexdigest())
    src = Path('src/info-api/src/role_cache.rs').read_text()
    driver = Path(__file__).with_name('check.rs').read_text()
    local = Path(tmp)/'check.rs'
    local.write_text(driver.replace('../../../../src/info-api/src/', ''))
    for original, mutation in [('self.nanosecond % 1_000_000_000', 'self.nanosecond'),
                               ('total >= 86_400', 'total > 86_400'),
                               ('expiry > now', 'expiry >= now')]:
        if not (src.count(original)==1):
            raise AssertionError()
        (Path(tmp)/'role_cache.rs').write_text(src.replace(original, mutation))
        subprocess.run(['rustc','--edition=2021','-O',local,'-o',probe],check=True)
        bad = subprocess.check_output([probe],input=inputs)
        errors = sum(bad[i:i+14]!=expected[i:i+14] for i in range(0,len(expected),14))
        if not (errors):
            raise AssertionError()
        print('rejected',mutation,'incorrect records',errors)

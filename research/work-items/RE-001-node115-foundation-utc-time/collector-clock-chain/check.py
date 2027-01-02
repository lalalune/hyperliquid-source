"""Replay UTC and its error dispatch in one three-unit ThinLTO build."""
from pathlib import Path
import json
import runpy
import subprocess
import tempfile

if not (__debug__):
    raise AssertionError()
here = Path(__file__).resolve().parent
p = here.parent / 'collector-clock'
lib = runpy.run_path(str(p / 'check.py'))
image, run, select = (lib[k] for k in ('image', 'run', 'select'))
ends = {0x1567a40:0x1567a46, 0x1629690:0x1629795, 0x1629420:0x1629545,
        0x1629a20:0x1629a29, 0x1686bd0:0x1686e46, 0x1686b70:0x1686bcf,
        0x168aa10:0x168aa23, 0x1680500:0x16806c0, 0x16892a0:0x1689364}
slots = {0x64e0990:0x1629690, 0x6405558:0x1629420, 0x64e1598:0x16892a0,
         0x6407910:0x1686bd0, 0x6407918:0x1686b70, 0x6407920:0x168aa10,
         0x64df6f0:0x1680500}
lib['verify'](ends.copy(), slots.copy())
print(run('objdump','--version').splitlines()[0])


def data_slots(path, symbol):
    block = run('objdump','-r',path).split('RELOCATION RECORDS FOR [.data.rel.ro.'+symbol+']:\n')[1]
    result = {}
    for row in block.split('\n\n')[0].splitlines()[1:]:
        print(row)
        off, kind, name = row.split()
        if not (kind == 'R_X86_64_64'):
            raise AssertionError()
        result[int(off,16)] = name
    return result


def build():
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        t = Path(tmp).resolve()
        subprocess.run(['bash',p/'build.sh',t,'3'],check=True)
        found = {}
        for pattern in ('chrono','node115_base','core'):
            for path in t.glob('probe.'+pattern+'-*.o'):
                obj = path.read_bytes()
                for names, body, _ in lib['functions'](obj):
                    for name in names:
                        if any(s in name for s in ('3Utc3now17h','7utc_now17h','15SystemTimeErrorNt',
                                'fmt..Debug','PadAdapter','4core3fmt5write','8DurationNt')):
                            found[name] = body,lib['operands'](obj,name),path
        wrapper, clock, fmt = [select(found,s) for s in ('7utc_now17h','3Utc3now17h','15SystemTimeErrorNt')]
        if not (wrapper[2][0][3] == clock[0]):
            raise AssertionError()
        vt = clock[2][4]
        if not (vt[4] == image[0x6403540:0x6403560]):
            raise AssertionError()
        if not (data_slots(clock[3],vt[3]) == {24:fmt[0]}):
            raise AssertionError()
        if not (fmt[2][0][4] == image[0x46c5e9:0x46c5f8] == b'SystemTimeError'):
            raise AssertionError()
        cb = fmt[2][2][3]
        if not (cb == fmt[2][5][3]):
            raise AssertionError()
        callback = (cb,*found[cb])
        duration = callback[2][0][3]
        core, = t.glob('probe.core-*.o')
        methods = data_slots(core,fmt[2][4][3])
        if not (sorted(methods) == [24,32,40]):
            raise AssertionError()
        pads = [(name,*found[name]) for name in methods.values()]
        for item, token in zip(pads,('write_str','write_char','write_fmt')):
            if not ('PadAdapter' in item[0] and token in item[0]):
                raise AssertionError()
        if not (pads[2][2][0][3] == fmt[2][4][3]):
            raise AssertionError()
        if not (pads[2][2][0][4] == image[0x64058f8:0x6405928]):
            raise AssertionError()
        if not (pads[0][2][0][4] == pads[1][2][0][4] == image[0x45a128:0x45a12c] == b'    '):
            raise AssertionError()
        write = pads[2][2][1][3]
        items = [wrapper,clock,fmt,callback,*pads,(write,*found[write]),(duration,*found[duration])]
        return [(*item[:3],None) for item in items]


items = build()
if not (items == build()):
    raise AssertionError()
plans = []
for packet in (p,here.parent/'collector-clock-error'):
    for record in json.loads((packet/'records.json').read_text())['bodies']:
        plans.append([(r['offset'],r['kind'],r['symbol'].split('17h')[0].split('.llvm')[0]
                       if not r['symbol'].startswith('anon') else 'anon',int(r['va'],16))
                      for r in record['relocations']])
plans.extend([[(574,2,'.Lanon',0x45a128)],[(31,2,'.Lanon',0x45a128)],
              [(9,2,'anon',0x64078f8),(15,9,'4core3fmt5write',0x64df6f0)],[],
              [(27,2,'anon',0x46e770),(55,2,'anon',0x4790e6),(101,2,'anon',0x4790e4),
               (145,2,'anon',0x4790e1),(164,2,'anon',0x4790df),(186,4,'fmt_decimal',0x16864b0)]])
pairs = []
for i,(pc,item,fields) in enumerate(zip(ends,items,plans,strict=True)):
    dependency = [None,'chrono 0.4.38','rust-std'][i] if i<3 else 'rust-core'
    for ref,field in zip(item[2],fields):
        if i==8 and ref[1]==2:
            data,va = ref[4],field[3]
            if not (data and data == image[va:va+len(data)]):
                raise AssertionError()
            print(hex(va),data.hex())
    pairs.append((lib['compare'](item,pc,ends[pc],fields,dependency),item[1]))
lib['save'](here,pairs)

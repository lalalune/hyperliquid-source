"""Static call and string scanner model, with sibling packet controls."""
from pathlib import Path
import runpy, sys
here=Path(__file__).parent
sys.path.insert(0,str(here.parent/'json-unit-value'))
from replay import body, compare, img
m=runpy.run_path(str(here.parent/'json-key-escapes'/'replay.py'))
r=m['reader']
tags=[m['imm'](r[x]) for x in (0x195,0x159,0x172)]
assert tags==[0,1,2]
for a in (0x1d76fd0,0x3ef2ab0):
    code=body(a)
    call=code[a+0x110]
    slot=call.address+call.size+call.disp
    assert call.mnemonic=='call' and slot==0x64e08f8
    record=img.relative_addends([slot])[slot]
    print('ELF relative',hex(slot),record)
    assert record[1]==0x5c56b60
    assert code[a+0xf7].op_str=='qword ptr [rdi + 0x10], 0'
    assert code[a+0x116].operands[-1].imm==tags[2]
    assert code[a+0x120].operands[0].imm==a+0x2f6
    assert code[a+0x135].operands[-1].imm==5

prefix=b'{"m":\n"'
cases=[prefix+x for x in (b'',b'abc',b'abc\\',b'"',b'abc\\n\\t\\"tail"}')]
cases += [prefix+b'x\\'+bytes([b])+b'y"}' for b in range(128) if b!=m['unicode_byte']]
for n in range(24):
    stem=prefix+b'a'*n
    cases.extend(stem+bytes([x])+b'abcdefghij"}' for x in range(128))
    cases.append(stem+'é😀'.encode()+b'"}')
    cases.append(stem+b'\\n'+'é😀'.encode()+b'"}')

def model(data,swap=False,advance=True):
    i=len(prefix)
    text=bytearray()
    scratch=False
    while True:
        j=m['stop'](data,i)
        text.extend(data[i:j])
        i=j
        if i==len(data):
            status=m['eof']
            break
        token=data[i]
        i+=1
        if token==m['quote']:
            return f'{i} {tags[scratch^swap]}:{text.hex()}'
        if token!=m['slash']:
            i-=int(not advance)
            status=m['control']
            break
        if i==len(data):
            status=m['eof']
            break
        escape=data[i]
        i+=1
        if escape not in m['mapping']:
            assert escape!=m['unicode_byte']
            status=m['invalid']
            break
        scratch=True
        text.append(m['mapping'][escape])
    return f'{i} {tags[2]}:{status}:{data[:i].count(10)+1}:{i-data.rfind(bytes([10]),0,i)-1}'

expected=list(map(model,cases))
for change in (dict(swap=True),dict(advance=False)):
    errors=sum(model(x,**change)!=y for x,y in zip(cases,expected))
    assert errors
    print(change, errors)
compare([x.hex() for x in cases],expected,here/'probe.rs','md-diag-string')

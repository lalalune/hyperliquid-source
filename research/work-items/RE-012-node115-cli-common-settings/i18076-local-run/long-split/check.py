"""Static #115 run long-name split versus the two current Rust expressions."""
import contextlib
import io
import subprocess
import sys
import tempfile
from pathlib import Path

parent = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(parent / "scanner-settings"))
with contextlib.redirect_stdout(io.StringIO()) as trace:
    from settings import code, imm, edge, span, slot, img, digest, md
    from lookup import groups
assert trace.getvalue() == (parent / "scanner-settings/settings.log").read_text(encoding="utf-8")
print(digest, "settings and lookup equal, FDE 0x1630c90..0x16352c2")
for a,b in [(0x16317de,0x16317f3),(0x1631888,0x163191b),(0x16319e0,0x1631a11),
            (0x1631add,0x1631b4c),(0x1631b71,0x1631ba1),(0x1631c55,0x1631c96)]:
    span(a,b)
for a,op,b in [(0x16317ed,'je',0x1631888),(0x16318c9,'je',0x16319e0),
               (0x16318d7,'jne',0x16318c0),(0x16318e9,'jne',0x1631b71),
               (0x16318f7,'jne',0x16318e0),(0x16319f9,'jne',0x1631add),
               (0x1631a07,'jne',0x16319f0),(0x1631b1b,'jne',0x1631b00),
               (0x1631b4a,'jne',0x1631ba1),(0x1631b9b,'je',0x1631d21)]:
    edge(a,op,b)
assert imm(0x16317e3)==0x2d2d
assert imm(0x16318c5)==imm(0x1631b16)==61
assert imm(0x16318e5)==imm(0x16319f5)==45
assert code[0x1631b37].op_str=='r15, rsi'
assert code[0x1631c76].mnemonic=='setne'
print(img.writer(slot(code[0x1631c90]),0x163a070))

def split(token, plain=imm(0x16318e5), attached=imm(0x16319f5)):
    raw = token.encode()
    has = imm(0x16318c5) in raw
    start = 0
    while start < len(raw) and raw[start] == (attached if has else plain):
        start += 1
    if not has:
        return raw[start:].decode(), None
    end = raw.index(imm(0x1631b16), start)
    return raw[start:end].decode(), raw[end+1:].decode()

def fragment(crate, var, first, last):
    src = Path('src',crate,'src/cli.rs').read_text(encoding="utf-8")
    head = f'let Some({var}) = tok.strip_prefix("--")'
    assert src.count(head)==1
    start = src.index(first,src.index(head))
    block = src[start:src.index(last,start)]
    print(crate,head,block.strip())
    return head + ' else { unreachable!() };\n' + block

left = fragment('hl-node','rest','let (raw_name, inline_val)', '// Keep local')
right = fragment('node-runtime','key','let (name, inline)', 'if name == "chain"')
driver = """
fn main() {
    for line in std::io::stdin().lines() {
        let tok = line.unwrap();
""" + left + right + """
        assert_eq!((raw_name, inline_val.as_deref()), (name, inline));
        println!("{}\\t{}\\t{}", name, inline.is_some(), inline.unwrap_or(""));
    }
}
"""
names = groups['value'] + ['data-dir','http-bind','loopback-listen','loopback-peers']
tokens = ['-'*n+k+s for n in (2,3,4,17) for k in names
          for s in ('','=','=-x','=--dry-run','==x','=x=y','=é')]
tokens += ['---','----','--=','---=x']
expected = [split(t) for t in tokens]
for t,(k,v) in zip(tokens,expected):
    if t.startswith('---') and k in groups['value']:
        print(t,'target value hit',repr(v))
for label,kwargs in [('plain',dict(plain=43)),('attached',dict(attached=43))]:
    changes=sum(split(t,**kwargs)!=r for t,r in zip(tokens,expected))
    print(label,'dash to plus changes',changes)
    assert changes == (26 if label=='plain' else 146)
print(subprocess.check_output(['rustc','--version'],text=True).strip())
with tempfile.TemporaryDirectory(dir='work') as tmp:
    for level in ('0','3'):
        exe = tmp+'/probe'
        subprocess.run(['rustc','--edition=2024','-C','opt-level='+level,'-','-o',exe],
                       input=driver,text=True,check=True)
        lines = subprocess.check_output([exe],text=True,input='\n'.join(tokens)+'\n').splitlines()
        diffs = hits = 0
        for t,row,want in zip(tokens,lines,expected,strict=True):
            key,present,val = row.split('\t')
            got = key, val if present=='true' else None
            assert (got!=want)==t.startswith('---') and got[1]==want[1]
            diffs += got!=want
            hits += (got[0] in groups['value']) != (want[0] in groups['value'])
        print('opt',level,'tokens',len(lines),'name differences',diffs,'value lookup changes',hits)
        assert (diffs,hits)==(129,42)

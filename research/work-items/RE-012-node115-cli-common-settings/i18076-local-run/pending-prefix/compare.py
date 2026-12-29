"""Offline comparison of the real Rust predicate against decoded tag-one branches."""
import contextlib
import hashlib
import io
from pathlib import Path
import subprocess
import sys

parent = Path(__file__).resolve().parent.parent
settings = parent/'scanner-settings'
sys.path.insert(0,str(settings))
with contextlib.redirect_stdout(io.StringIO()) as out:
    from settings import code, span, imm, digest
assert out.getvalue() == (settings/'settings.log').read_text(encoding="utf-8")
print(digest,'settings replay equal')
span(0x162cdfe,0x162ce57)
span(0x16311fb,0x1631226)

source = Path('src/node-runtime/src/cli.rs').read_text(encoding="utf-8")
start = source.index('pub fn starts_option_token(')
item = source[start:source.index('\n}',start)+2]
print('item sha256',hashlib.sha256(item.encode()).hexdigest())
print(item)
harness = item + r"""
fn main() {
    use std::io::{Read, Write};
    let mut bytes = Vec::new();
    std::io::stdin().read_to_end(&mut bytes).unwrap();
    let mut bytes = bytes.as_slice();
    let mut results = Vec::new();
    while let Some((&n, tail)) = bytes.split_first() {
        let (token, rest) = tail.split_at(usize::from(n));
        results.push(u8::from(starts_option_token(std::str::from_utf8(token).unwrap())));
        bytes = rest;
    }
    std::io::stdout().write_all(&results).unwrap();
}
"""
# All valid UTF-8 strings through two bytes, including NUL as a function
# input only. Extend each two-byte prefix with an ASCII suffix.
two = [bytes([a,b]) for a in range(128) for b in range(128)]
two += [chr(c).encode() for c in range(128,2048)]
cases = [b''] + [bytes([a]) for a in range(128)] + two + [x+b'x' for x in two]
examples = ['--data-dir','--http-bind','--loopback-listen','--loopback-peers',
            '--dry-run','--write-trades','--help','-é','—x','-1','-','--','=-x']
cases += [s.encode() for s in examples]
stream = b''.join(bytes([len(t)])+t for t in cases)
print(subprocess.check_output(['rustc','-V'],text=True).strip())
work = Path('work/i18076')
work.mkdir(parents=True,exist_ok=True)
results = []
for level in ('0','3'):
    exe = work/('prefix-'+level)
    subprocess.run(['rustc','--edition=2024','-C','opt-level='+level,'-o',exe,'-'],
                   input=harness.encode(),check=True)
    result = subprocess.check_output([exe],input=stream)
    assert len(result)==len(cases)
    print('opt',level,'rows',len(result),'true',sum(result),hashlib.sha256(result).hexdigest())
    results.append(result)
assert results[0] == results[1]

# Follow only the classifier tail. Stack +0xc has low byte zero. Track
# register low bytes except for RAX during the length comparisons.
decoded = {pc:(i.mnemonic,i.op_str.split(", "),pc+i.size) for pc,i in code.items() if 0x162ce0d<=pc<=0x162ce55}
constants = {pc:imm(pc) for pc,(_,args,_) in decoded.items() if args[-1][0].isdigit()}
def classify(token,changes):
    pc = 0x162ce0d
    regs = {}
    def reg(name):
        return {'rax':'a','eax':'a','al':'a','ebp':'b','bpl':'b','ecx':'c','cl':'c'}[name]
    for _ in range(32):
        op,args,nxt = decoded[pc]
        def value(s):
            if s == 'qword ptr [rsp + 0x10]':
                return len(token)
            if s == 'dword ptr [rsp + 0xc]':
                return 0
            if s in ('word ptr [r14]','byte ptr [r14]'):
                n = 2 if s.startswith('word') else 1
                assert len(token)>=n
                return int.from_bytes(token[:n],'little')
            if s[0].isdigit():
                return changes.get(pc,constants[pc])
            return regs[reg(s)]
        if pc==0x162ce16:
            assert code[pc].op_str=='r14, qword ptr [rsp + 0x18]'
        elif op=='mov':
            regs[reg(args[0])] = value(args[1])
        elif op in ('cmp','test'):
            x,y = map(value,args)
            zf = x==y if op=='cmp' else (x&y)==0
            cf = op=='cmp' and x<y
        elif op in ('je','jb','jmp'):
            if op=='jmp' or (zf if op=='je' else cf):
                nxt = constants[pc]
        elif op=='sete':
            regs[reg(args[0])] = int(zf)
        elif op in ('xor','and','or'):
            dest = reg(args[0])
            if op=='xor' and args[0]==args[1]:
                regs[dest]=0
            else:
                x,y = map(value,args)
                regs[dest]={'xor':x^y,'and':x&y,'or':x|y}[op]
        else:
            raise AssertionError(hex(pc))
        if pc==0x162ce55:
            return regs['a']&1
        pc=nxt
    raise AssertionError('unexpected path')

def sweep(changes):
    # The tail observes length and at most the first two bytes.
    cache = {}
    for t in cases:
        key = len(t),t[:2]
        if key not in cache:
            cache[key] = classify(t,changes)
        yield cache[key]

expected = bytes(sweep({}))
assert results[0]==expected
print('mismatches 0')
for s in examples:
    print(repr(s),classify(s.encode(),{}))
for pc,replacement in [(0x162ce12,3),(0x162ce29,43),(0x162ce51,0)]:
    changed = bytes(sweep({pc:replacement}))
    diff = [n for n,(x,y) in enumerate(zip(changed,results[0])) if x!=y]
    print('immediate control',hex(pc),replacement,'mismatches',len(diff),'first',cases[diff[0]])
    assert diff

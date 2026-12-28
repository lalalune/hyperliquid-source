"""Follow the DEX cap diagnostic through the formatter arguments in one link."""
from order import (HERE, Path, display, e, require, digest, sys, re,
                   digit_pairs, subprocess, os)
import order
LEND=HERE.parent/'RE-008-node115-lend-error-display/harness'

def chrono_deps(cache):
    return order.chrono_deps(cache, remap=True)


def source(src, paired):
    src=order.source(src, paired)
    a,b=src.index('pub enum L1Error'),src.index('impl Display for L1Error')
    body=src[a:b].replace('u32','AssetId').replace('u64','Nonce')
    src=src[:a]+body+src[b:]
    src=src.replace('separate_scalar!(Index, usize);','pub type Index=usize;')
    src=src.replace('separate_scalar!(Scale, f64);','pub type Scale=f64;')
    src=src.replace('nested!(Borrow, borrow);','').replace('nested!(Cancel, cancel);','').replace('nested!(Event, event);','')
    app=(LEND/'app/src/main.rs').read_text(encoding="utf-8")
    src+=app[app.index('pub enum LendActionError'):app.index('#[inline(never)]')].replace('LendActionError','Borrow').replace('FastCancelError','Cancel')
    src+=(LEND/'lend/src/lib.rs').read_text(encoding="utf-8").split('use units::Usd;')[1]
    src+=(LEND/'units/src/lib.rs').read_text(encoding="utf-8").split('use core::fmt;')[1]
    src=src.replace('impl fmt::Display for Usd {','impl fmt::Display for Usd { #[inline(never)]')
    events=re.findall(r'(\d+) => Some\((".*")\)',src.split('fn event(')[1].split('_ => None')[0])
    src+='pub enum Event{'+','.join('V'+n for n,_ in events)+'} impl Display for Event{fn fmt(&self,f:&mut fmt::Formatter)->fmt::Result{match self{'+','.join('Self::V'+n+'=>f.pad('+t+')' for n,t in events)+'}}}'
    src=src[:src.index('pub struct Leverage')] + (HERE/'args.rs').read_text(encoding="utf-8") + src[src.index('pub struct Perp'):]
    src=src[:src.index('pub struct Pause(u8)')]+src[src.index('const LIMIT_1:'):]
    if paired:
        src=src.replace('opaque!(Eth);','')
    else:
        src=src[:src.index('impl Display for Eth')] + src[src.index('pub struct Perp'):]
    if paired:
        # The Position field and the three standalone asset arguments use Debug.
        src=src[:src.index('pub struct Perp')]+"""
#[derive(Debug)]
pub struct Perp(usize);
#[derive(Debug)]
pub enum Position { Cross, Isolated { asset: Perp } }
"""+src[src.index('mod nested'):]
        for tag in (33,34,37,101):
            line, = [s for s in src.splitlines() if s.startswith(f'Self::E{tag}(')]
            fmt = line.replace('{} {}','{} {:?}') if tag==33 else line.replace('{}','{:?}')
            src = src.replace(line,fmt)
    # The source negative swaps both static Pause writes to write_str.
    if not paired:
        src=src.replace('write!(f, "immediately after network upgrade")',
                        'f.write_str("immediately after network upgrade")')
        src=src.replace('write!(f, "during extreme L1 congestion")',
                        'f.write_str("during extreme L1 congestion")')
    return src.replace('scalar!(Amount, f64);','').replace('Amount(f64::','Usd(f64::')

DIRECT = {0x3d81950,0x44dbf20,0x38db4d0,0x3c4cda0,0x46dd780,0x46dd620,0x46dd7b0,0x44dbf30,0x46dd5e0,0x41c68e0,0x41c6930,
          0x44dbec0,0x4228da0,0x4228d20,0x4228de0,0x4228d60}
# Follow each object edge from its parent. The main comparison checks all
# corresponding target displacements, including all GOT addends.
EDGES = [
    (0x38db4d0,113,0x46dcde0), (0x38db4d0,226,0x46dcde0),
    (0x41c68e0,35,0x41c8ab0), (0x44dbec0,5,0x44e5f40),
    (0x4228da0,15,0x5bb78a0), (0x4228d20,15,0x150d0c0),
    (0x150d0c0,12,0x5bb78a0), (0x5bb78a0,19,0x5bb77d0),
    (0x5bb77d0,5,0x5bb7fe0), (0x5bb7fe0,78,0x5bb92e0),
    (0x4228de0,15,0x4304280), (0x4228d60,15,0x41d5360),
]


def extend(names, funcs, parent):
    for f in parent:
        dst=f['referent']
        if dst in DIRECT:
            name=f['symbol'].removeprefix('.text.')
            require(names.setdefault(dst,name)==name,'one adapter per address')
    require(DIRECT.issubset(names),'all direct edges')
    for f in parent:
        if f['kind']==9:
            va,name = f['referent'],f['symbol']
            require(names.setdefault(va,name)==name, 'inconsistent parent GOT')
    require({0x1680500,0x1688740,0x1689420,0x44e5c20}.issubset(names), 'parent GOT')
    for va,off,dst in EDGES+[(0x41c8ab0,198,0x44e5c20),(0x46dd5e0,15,0x1688a20)]:
        (obj,sec),=funcs[names[va]]
        rel=obj.get_section_by_name('.rela'+sec.name)
        symtab=obj.get_section(rel['sh_link'])
        labels=[]
        for r in rel.iter_relocations():
            sym=symtab.get_symbol(r['r_info_sym'])
            if r['r_offset']==off:
                label=sym.name or obj.get_section(sym['st_shndx']).name
                labels.append(label.removeprefix('.text.'))
        name,=labels
        require(names.setdefault(dst,name)==name,'inconsistent callback')
    require(len(names)==len(set(names.values())),'formatter aliases')


def negative(img, funcs, inputs):
    result = order.negative(img, funcs, inputs)
    name, = [k for k in funcs if 'support..L1Error$u20$as$u20$core..fmt..Display' in k]
    (obj,sec), = funcs[name]
    refs = obj.get_section_by_name('.rela'+sec.name)
    syms = obj.get_section(refs['sh_link'])
    prior = e.json.loads((HERE/'display.json').read_bytes())['display']['fields']
    offsets = {f['offset'] for f in prior if f['referent']==0x46dd780}
    names = set()
    for r in refs.iter_relocations():
        if r['r_offset'] in offsets:
            sym = syms.get_symbol(r['r_info_sym'])
            names.add(sym.name or obj.get_section(sym['st_shndx']).name)
    name, = names
    (_,text), = funcs[name.removeprefix('.text.')]
    require(text.data_size==58, 'Pause control')
    print('Pause write_str', text.data_size, 'target 47')
    result['pause'] = text.data().hex()
    for va,size in ((0x3d81950,514),(0x44dbf20,6),(0x38db4d0,54),(0x3c4cda0,95)):
        offsets = {f['offset'] for f in prior if f['referent']==va}
        names = set()
        for r in refs.iter_relocations():
            if r['r_offset'] in offsets:
                sym = syms.get_symbol(r['r_info_sym'])
                names.add(sym.name or obj.get_section(sym['st_shndx']).name)
        name, = names
        (_,text), = funcs[name.removeprefix('.text.')]
        require(text.data_size==size, 'Display control')
        print('control',hex(va),size)
        result[hex(va)] = text.data().hex()
    return result


def compare(node, frames, relative, funcs, parent, digits):
    matches = order.compare(node,frames,relative,funcs,parent,digits,extend)
    require(len(matches)==77, 'all matches')
    direct = {f['referent'] for f in parent if f['role']=='formatter'}
    require(len(direct)==26 and all(hex(va) in matches for va in direct), 'formatter closure')
    # A body found by name is only evidence here if reached from the parent.
    reached = {f['referent'] for f in parent if f['role']=='formatter' or f['kind']==9}
    pending = list(reached)
    while pending:
        row = matches[hex(pending.pop())]
        for field in row['fields']:
            targets = [field.get('referent',field['destination'])]
            targets.extend(entry for entry,_ in field.get('slots',[]))
            for entry in targets:
                if hex(entry) in matches and entry not in reached:
                    reached.add(entry)
                    pending.append(entry)
    require({hex(va) for va in reached}==set(matches), 'unreachable helper')
    outside = {f['referent'] for row in matches.values() for f in row['fields']
               if 'referent' in f and f['referent'] not in reached}
    require(outside=={0x5bd7df0,0x5c826c0}, 'unaccounted internal GOT destination')
    print('all 26 formatter entries, including Vec and Eth reference')
    print('reachable formatter and writer FDEs',len(reached))
    return matches


def primitive_deps(cache):
    probe=HERE.parent/'RE-002-node115-primitive-types-link/probe'
    target=cache/'pt-target'
    subprocess.run(['cargo','+1.95.0','build','--release','--offline','--locked','--quiet'],
                   cwd=probe,check=True,
                   env=dict(os.environ,CARGO_BUILD_JOBS='5',CARGO_TARGET_DIR=str(target)))
    for name in ('Cargo.toml','Cargo.lock'):
        print(name, digest((probe/name).read_bytes()))
    return target/'release/deps'


if __name__=='__main__':
    cache=Path(sys.argv[1]).resolve()
    result=display.run(cache,sys.modules[__name__],primitive_deps(cache),support_units=16)
    path=HERE/'args.json'
    if sys.argv[2:]==['--write']:
        path.write_text(result, encoding="utf-8")
    require(result==path.read_text(encoding="utf-8"),'argument replay')
    print('PASS cap diagnostics and argument adapters')

"""RE-001. Calendar hour at 0x1567ad0, including both conversion failures."""
import argparse
import json
from pathlib import Path
import re
import runpy
import struct

import capstone

HERE = Path(__file__).resolve().parent
worker = runpy.run_path(str(HERE.parent/'RE-001-node115-foundation-lock-worker/verify.py'))
calendar = runpy.run_path(str(HERE.parent/'RE-001-node115-foundation-calendar-parse/verify.py'))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require, summarize

read, fields = worker['read'], worker['fields']
liner = worker['release']['lock']['liner']
HOUR = 0x1567ad0
SLOT = 0x64e0f58
SLOTS = {0x64df6a0:(0x1680c30,'13unwrap_failed'),
         0x64e0ac0:(0x1686ad0,'3imphNtB6_7Display3fmt'),
         0x64df4c0:(0x1680cab,'16panic_in_cleanup')}
TABLES = {
    0x63fe860: (0,1,{24:(0x155c410,'15TryFromIntError')}),
    0x63fe8e0: (8,8,{0:(0x1569d30,'drop_in_place$LT$anyhow..Error'),
                      24:(0x1457040,'Debug$u20$for$u20$anyhow..Error')}),
}
VALUES = {0x46787b:b'called `Result::unwrap()` on an `Err` value',
          0x436682:b'\x13hour out of range: \xc0\0'}
SITES = {0x63fe660:44,0x63fe678:54}
OPERANDS = [0x46787b,0x63fe860,0x63fe660,0x64df6a0,0x64e0ac0,0x436682,
            0x150d950,0x46787b,0x63fe8e0,0x63fe678,0x64df6a0,0x63f0a50,0x64df4c0]


def calls(im):
    require(im.relative()[SLOT]==HOUR,'hour slot')
    text = im.named['.text']
    base = text['address']
    code = read(im,base,text['size'])
    i = -1
    edges = {}
    while (i:=code.find(b'\xff\x15',i+1))>=0 and i+6<=len(code):
        pc = base+i
        if pc+6+struct.unpack_from('<i',code,i+2)[0]==SLOT:
            edges.setdefault(im.fde(pc)[0],[]).append(pc)
    require(len(edges)==11 and sum(map(len,edges.values()))==28,'call count')
    decoder = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    for a,sites in edges.items():
        view = read(im,a,max(sites)+6-a)
        found = [pc for pc,n,op,arg in decoder.disasm_lite(view,a)
                 if op=='call' and n==6 and pc in sites and arg.startswith('qword ptr [rip ')]
        require(sites==found,'decoded call sites')
    return {hex(a):[hex(pc) for pc in pcs] for a,pcs in edges.items()}


EXPECTED_REPLAY_EVIDENCE_TXT_EXACT = ['RE-001 #3906 / #11196 Linux x86-64 #115 calendar-hour offline replay', 'The two original raw records.json diffs come from the same checkout under /node and /node-alt, --save in an isolated scratch copy.', 'Each checkout used CARGO_NET_OFFLINE=true and PYTHONPATH=.:tools.', 'rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', 'Read-only project path /node', 'bash research/work-items/RE-001-node115-foundation-hour/build.sh <work>/node-rebuild', 'python3 -B research/work-items/RE-001-node115-foundation-hour/verify.py <work>/node-rebuild', 'The original verifier stopped after checking linked.bin and unlinked.bin.', 'ValueError: changed records.json', 'python3 -B research/work-items/RE-001-node115-foundation-hour/verify.py <work>/node-rebuild --save', '@@ -6,7 +6,7 @@', '       "end": 22444948,', '       "method": "calendar hour",', '       "dependency": null,', '-      "symbol": "_ZN6driver4time13calendar_hour17hf6282fbd6ff3c35fE",', '+      "symbol": "_ZN6driver4time13calendar_hour17h835ff26d704b0994E",', '       "source_offset": 0,', '       "source_body_sha256": "5633af48ac4ab84223a43a74f7bb9d2d4ec45f39583746b09732bd590a06bb77",', '       "target_body_sha256": "1c40eb321e4ae81144d7199392e3294281f22a618155a9cba1e5b211f53fca87",', 'Read-only project path /node-alt', 'bash research/work-items/RE-001-node115-foundation-hour/build.sh <work>/node-alt-rebuild', 'python3 -B research/work-items/RE-001-node115-foundation-hour/verify.py <work>/node-alt-rebuild', 'The original verifier stopped after checking linked.bin and unlinked.bin.', 'ValueError: changed records.json', 'python3 -B research/work-items/RE-001-node115-foundation-hour/verify.py <work>/node-alt-rebuild --save', '@@ -6,7 +6,7 @@', '       "end": 22444948,', '       "method": "calendar hour",', '       "dependency": null,', '-      "symbol": "_ZN6driver4time13calendar_hour17hf6282fbd6ff3c35fE",', '+      "symbol": "_ZN6driver4time13calendar_hour17h50e215bcdd16f22eE",', '       "source_offset": 0,', '       "source_body_sha256": "5633af48ac4ab84223a43a74f7bb9d2d4ec45f39583746b09732bd590a06bb77",', '       "target_body_sha256": "1c40eb321e4ae81144d7199392e3294281f22a618155a9cba1e5b211f53fca87",', 'The replay comparison accepts only the local function symbol hash variation.', 'Original upstream verifier SHA-256 eb78ff0cc9887d8e6a8483cd0d2df662a94a5c349a78265cb1c7aec99261c280', 'Patched verifier SHA-256 d309663cb146cb1bac5561fede2231746a54dc4fe6487a0f5ff176477ae0f3eb', 'The next output was recorded with the patched verifier mounted over its parent checkout. The first line is the authenticated #115 digest, the second the checkout commit.', 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node', 'a817a1a3ec8e1f79a80666ec2e6ed0bd1f7f47a9', 'README.md: OK', 'build.sh: OK', 'formatter.py: OK', 'formatter.rs: OK', 'linked.bin: OK', 'main.rs: OK', 'rebuilt.hex: OK', 'records.json: OK', 'unlinked.bin: OK', 'validation.txt: OK', 'verify.py: OK', 'Calendar hour symbol: archived _ZN6driver4time13calendar_hour17hf6282fbd6ff3c35fE, rebuilt _ZN6driver4time13calendar_hour17h835ff26d704b0994E', 'one-copy replay matches including three binary/hex files', 'Calendar hour symbol: archived _ZN6driver4time13calendar_hour17hf6282fbd6ff3c35fE, rebuilt _ZN6driver4time13calendar_hour17h835ff26d704b0994E', 'two-copy replay matches including three binary/hex files', 'Calendar hour symbol: archived _ZN6driver4time13calendar_hour17hf6282fbd6ff3c35fE, rebuilt _ZN6driver4time13calendar_hour17h835ff26d704b0994E', 'replay replay matches including three binary/hex files', 'Calendar hour symbol: archived _ZN6driver4time13calendar_hour17hf6282fbd6ff3c35fE, rebuilt _ZN6driver4time13calendar_hour17h50e215bcdd16f22eE', 'replay replay matches including three binary/hex files', 'wrong name rejected: calendar hour symbol', 'non-hex rejected: calendar hour symbol', 'changed source rejected: changed records.json', 'changed target rejected: changed records.json', 'changed helper rejected: changed records.json', 'changed relocation rejected: changed records.json', 'changed text rejected: changed records.json', 'verify.py local', '28 calls in 11 FDEs, two vtables, two unwrap locations.', 'Rejected five arithmetic or offset changes and 13 redirects.', "Hour {'bytes': 196, 'raw_equal_bytes': 144, 'relocation_bytes': 52, 'non_relocation_bytes': 144, 'equal_non_relocation_bytes': 144, 'windows': 1, 'raw_equal_windows': 0, 'relocation_qualified_windows': 1}", "Rechecked {'bytes': 326, 'raw_equal_bytes': 278, 'relocation_bytes': 52, 'non_relocation_bytes': 274, 'equal_non_relocation_bytes': 274, 'windows': 6, 'raw_equal_windows': 1, 'relocation_qualified_windows': 6}", 'TryFromIntError Debug 291 vs 293.', "Formatter inputs {'bytes': 314, 'raw_equal_bytes': 276, 'relocation_bytes': 40, 'non_relocation_bytes': 274, 'equal_non_relocation_bytes': 274, 'windows': 2, 'raw_equal_windows': 0, 'relocation_qualified_windows': 2}", "Four support bodies {'bytes': 1809, 'raw_equal_bytes': 1777, 'relocation_bytes': 32, 'non_relocation_bytes': 1777, 'equal_non_relocation_bytes': 1777, 'windows': 4, 'raw_equal_windows': 0, 'relocation_qualified_windows': 4}", 'Placed 314/314 bytes in two FDEs. Rejected duplicate text at 0x4645bb', 'Calendar hour symbol: archived _ZN6driver4time13calendar_hour17hf6282fbd6ff3c35fE, rebuilt _ZN6driver4time13calendar_hour17ha0d02ab6187ea509E', 'verify.py node-rebuild', '28 calls in 11 FDEs, two vtables, two unwrap locations.', 'Rejected five arithmetic or offset changes and 13 redirects.', "Hour {'bytes': 196, 'raw_equal_bytes': 144, 'relocation_bytes': 52, 'non_relocation_bytes': 144, 'equal_non_relocation_bytes': 144, 'windows': 1, 'raw_equal_windows': 0, 'relocation_qualified_windows': 1}", "Rechecked {'bytes': 326, 'raw_equal_bytes': 278, 'relocation_bytes': 52, 'non_relocation_bytes': 274, 'equal_non_relocation_bytes': 274, 'windows': 6, 'raw_equal_windows': 1, 'relocation_qualified_windows': 6}", 'TryFromIntError Debug 291 vs 293.', "Formatter inputs {'bytes': 314, 'raw_equal_bytes': 276, 'relocation_bytes': 40, 'non_relocation_bytes': 274, 'equal_non_relocation_bytes': 274, 'windows': 2, 'raw_equal_windows': 0, 'relocation_qualified_windows': 2}", "Four support bodies {'bytes': 1809, 'raw_equal_bytes': 1777, 'relocation_bytes': 32, 'non_relocation_bytes': 1777, 'equal_non_relocation_bytes': 1777, 'windows': 4, 'raw_equal_windows': 0, 'relocation_qualified_windows': 4}", 'Placed 314/314 bytes in two FDEs. Rejected duplicate text at 0x4645bb', 'Calendar hour symbol: archived _ZN6driver4time13calendar_hour17hf6282fbd6ff3c35fE, rebuilt _ZN6driver4time13calendar_hour17h835ff26d704b0994E', 'verify.py node-alt-rebuild', '28 calls in 11 FDEs, two vtables, two unwrap locations.', 'Rejected five arithmetic or offset changes and 13 redirects.', "Hour {'bytes': 196, 'raw_equal_bytes': 144, 'relocation_bytes': 52, 'non_relocation_bytes': 144, 'equal_non_relocation_bytes': 144, 'windows': 1, 'raw_equal_windows': 0, 'relocation_qualified_windows': 1}", "Rechecked {'bytes': 326, 'raw_equal_bytes': 278, 'relocation_bytes': 52, 'non_relocation_bytes': 274, 'equal_non_relocation_bytes': 274, 'windows': 6, 'raw_equal_windows': 1, 'relocation_qualified_windows': 6}", 'TryFromIntError Debug 291 vs 293.', "Formatter inputs {'bytes': 314, 'raw_equal_bytes': 276, 'relocation_bytes': 40, 'non_relocation_bytes': 274, 'equal_non_relocation_bytes': 274, 'windows': 2, 'raw_equal_windows': 0, 'relocation_qualified_windows': 2}", "Four support bodies {'bytes': 1809, 'raw_equal_bytes': 1777, 'relocation_bytes': 32, 'non_relocation_bytes': 1777, 'equal_non_relocation_bytes': 1777, 'windows': 4, 'raw_equal_windows': 0, 'relocation_qualified_windows': 4}", 'Placed 314/314 bytes in two FDEs. Rejected duplicate text at 0x4645bb', 'Calendar hour symbol: archived _ZN6driver4time13calendar_hour17hf6282fbd6ff3c35fE, rebuilt _ZN6driver4time13calendar_hour17h50e215bcdd16f22eE']

def replay_evidence_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_REPLAY_EVIDENCE_TXT_EXACT else 'replay-evidence.txt'


def verify(im, directory):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if replay_evidence_txt_exact_mismatch(open(_exact_dir / 'replay-evidence.txt').read().splitlines()):
        raise AssertionError('replay-evidence.txt exact mismatch')
    calendar['target_checks'](im)
    incoming = calls(im)
    index,_ = worker['release']['inputs'](directory)
    name, = [n for n in index if '13calendar_hour17' in n]
    b,s = index[name]
    raw = b.data[s]
    masks = fields(b,s)
    end = im.exact_fde(HOUR)[1]
    linked = read(im,HOUR,end-HOUR)
    metrics = compare(raw,linked,masks)
    require(len(raw)==196 and metrics['relocation_qualified'],'hour')
    helpers,negative = {},{}

    def helper(a,label,marker):
        sym = label.removeprefix('.text.').removeprefix('unlikely.')
        require(marker in sym,'callee')
        owner,sec = index[sym]
        data = owner.data[sec]
        length = im.exact_fde(a)[1]-a
        target = read(im,a,length)
        fixups = fields(owner,sec)
        item = dict(symbol=sym,source_hex=data.hex(),relocations=fixups,
                    target_size=length,target_body_sha256=digest(target))
        if a==0x155c410:
            require((len(data),length)==(291,293) and read(im,0x467658,15)==b'TryFromIntError'
                    and calendar['disp'](im,0x155c433)==0x467658,'integer failure')
            negative[hex(a)] = item
        else:
            item['comparison'] = compare(data,target,fixups)
            require(item['comparison']['relocation_qualified'],'support')
            helpers[hex(a)] = item
        return sym

    def vtable(dest,sec):
        size,align,methods = TABLES[dest]
        header = struct.pack('<QQQQ',0,size,align,0)
        require(b.data[sec]==header==read(im,dest,32),'table layout')
        entries = {}
        for p,k,add,(key,_,val) in b.operands(sec):
            addr,marker = methods[p]
            require((k,add,val)==(1,0,0) and im.relative()[dest+p]==addr,'method pointer')
            entries[p] = dict(address=addr,symbol=helper(addr,key,marker))
        require(entries.keys()==methods.keys(),'table slots')
        return entries

    links = []
    for (pos,kind,add,(label,sec,val)),dest in zip(b.operands(s),OPERANDS,strict=True):
        require(add==-4 and liner['destination'](linked,HOUR,pos)==dest,'operand binding')
        link = dict(offset=pos,destination=dest,symbol=label)
        if dest in SLOTS:
            addr,marker = SLOTS[dest]
            require(kind==9 and im.relative()[dest]==addr,'slot')
            link.update(callee=addr,symbol=helper(addr,label,marker))
        elif dest==0x150d950:
            require(kind==4,'direct error')
            link['symbol'] = helper(dest,label,'10format_err17')
        elif dest==0x63f0a50:
            require(kind==4 and label==liner['bucket']['plt_import'](im,dest)=='_Unwind_Resume','plt')
        else:
            require(kind==2,'data')
            if dest in VALUES:
                literal = VALUES[dest]
                require(b.data[sec][val:val+len(literal)]==literal==read(im,dest,len(literal)),'text')
                link['literal_hex'] = literal.hex()
            elif dest in TABLES:
                require(val==0,'vtable offset')
                link['entries'] = vtable(dest,sec)
            else:
                (p,k,d,(_,path,base)), = b.operands(sec)
                _,size,line,column = struct.unpack('<QQII',b.data[sec])
                file = b.data[path][base+d:base+d+size].decode()
                loc = im.location(dest,im.relative())
                source = HERE.parents[2]/'src/node115-base/src/time.rs'
                require((p,k,val)==(0,1,0) and loc==('base/src/time.rs',57,SITES[dest]) and
                        Path(file).resolve()==source and column==loc[2] and
                        source.read_text().splitlines()[line-1][column-1:].startswith('unwrap()'),
                        'unwrap location')
                link.update(location=loc,source=[file,line,column])
        damaged = bytearray(linked)
        damaged[pos] ^= 1
        require(liner['destination'](damaged,HOUR,pos)!=dest,'redirect control')
        links.append(link)
    for pos in (7,10,19,30,37):
        changed = bytearray(linked)
        changed[pos] ^= 1
        require(not compare(raw,changed,masks)['relocation_qualified'],'conversion control')
    require(len(helpers)==6 and len(negative)==1,'support count')
    row = dict(start=HOUR,end=end,method='calendar hour',dependency=None,symbol=name,
               source_offset=0,source_body_sha256=digest(raw),target_body_sha256=digest(linked),
               comparison=metrics,relocations=masks,bindings=links)
    print('28 calls in 11 FDEs, two vtables, two unwrap locations.')
    print('Rejected five arithmetic or offset changes and 13 redirects.')
    print('Hour',summarize([metrics]))
    print('Rechecked',summarize([x['comparison'] for x in helpers.values()]))
    print('TryFromIntError Debug 291 vs 293.')
    return dict(target_sha256=SHA256,records=[row],rechecked=helpers,negative=negative,
                callers=incoming),raw


def check_records(archived, replay):
    # Cargo's path dependencies affect the Rust type hash in the local
    # driver's symbol. Keep both labels visible and all other fields exact.
    original = json.loads(archived)['records'][0]['symbol']
    rebuilt = json.loads(replay)['records'][0]['symbol']
    pattern = r'_ZN6driver4time13calendar_hour17h[0-9a-f]{16}E'
    require(re.fullmatch(pattern, original) and re.fullmatch(pattern, rebuilt),
            'calendar hour symbol')
    require(archived.count(original) == 1 and archived.replace(original, rebuilt, 1) == replay,
            'changed records.json')
    if original != rebuilt:
        print(f'Calendar hour symbol: archived {original}, rebuilt {rebuilt}')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory',type=Path)
    parser.add_argument('--save',action='store_true')
    args = parser.parse_args()
    im = load_image()
    doc,code = verify(im,args.directory/'hour')
    existing = HERE.parent / 'RE-001-node115-calendar-hour-identity'
    registered, = json.loads((existing/'windows.json').read_bytes())['records']
    require((existing/'bodies.bin').read_bytes() == code and
            all(registered[k] == doc['records'][0][k] for k in
                ('start', 'end', 'source_body_sha256', 'target_body_sha256')) and
            registered['relocations'] == [dict(x, width=4) for x in doc['records'][0]['relocations']],
            'registered split-helper comparison')
    formatter = runpy.run_path(str(HERE/'formatter.py'))
    doc['formatter'], raw, linked = formatter['verify'](im, args.directory/'formatter')
    for filename, data in [('unlinked.bin', raw), ('linked.bin', linked)]:
        path = HERE/filename
        if args.save:
            path.write_bytes(data)
        else:
            require(path.read_bytes() == data, f'changed {filename}')
    for filename,content in [('records.json',json.dumps(doc,indent=2)+'\n'),('rebuilt.hex',code.hex()+'\n')]:
        path = HERE/filename
        if args.save:
            path.write_text(content)
        elif filename == 'records.json':
            check_records(path.read_text(), content)
        else:
            require(path.read_text() == content,f'changed {filename}')

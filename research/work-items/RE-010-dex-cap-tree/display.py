"""RE-010 #3920. Can one 112-byte enum drive the cap destructor and Display?"""
import re
import sys
import error as e
from tree import HERE, require, digest, Path, json, io, struct, tempfile, ELFFile
sys.path.insert(0,str(HERE.parent/'RE-010-i3912-error-display-match'))
import generate
import importlib.util
spec = importlib.util.spec_from_file_location('action_fmt',generate.HERE/'verify.py')
fmt = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fmt)


def model(separate):
    src = generate.source().split('pub fn fixture')[0]
    src = src[:src.index('macro_rules! message')] + src[src.index('const LIMIT_'):]
    src = src.replace('include!("nested.rs");', (generate.DISPLAY/'nested.rs').read_text(encoding="utf-8"))
    src = src.replace('Failure','L1Error').replace('E342','UnknownPdi')
    # Avoid collapsing usize with u64, and Scale with f64 under ThinLTO.
    decl, rest = src.split('pub enum L1Error {')
    src = decl + 'pub enum L1Error {' + rest.replace('usize','Index')
    src = src.replace('scalar!(Scale, f64);', '''
macro_rules! separate_scalar {
    ($n:ident, $ty:ty) => {
        #[repr(transparent)]
        pub struct $n($ty);
        impl Display for $n {
            #[inline(never)]
            fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
                Display::fmt(&self.0, f)
            }
        }
    }
}
separate_scalar!(Index, usize);
separate_scalar!(Scale, f64);
''')
    tags = (e.MODEL/'tags.rs').read_text(encoding="utf-8")
    for k in (126,137,189,192,193,194,265):
        field = re.search('E'+str(k)+r'\([^)]*\)',tags)[0]
        src = src.replace(f'E{k},',field+',').replace(f'E{k}=>',f'E{k}(..)=>')
    src = src.replace('E261(String)','E261(String,Vec<[u64;2]>)').replace('E261(a)=>','E261(a,_)=>')
    if separate:
        src = src.replace('scalar!(Vault, Address);', '''
pub struct Vault(Address);
impl Display for Vault {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        Display::fmt(&self.0, f)
    }
}''')
    src += tags[tags.index('pub enum Inner'):]
    src += (HERE/'payload.rs').read_text(encoding="utf-8")
    debug = (HERE/'format.rs').read_text(encoding="utf-8")
    return src + debug[debug.index('impl core::fmt::Debug'):]


def run(cache, nested=None, primitive=None, support_units=None):
    data = e.BINARY_PATH.read_bytes()
    require(digest(data)==e.EXPECTED_BINARY_SHA256,'node #115')
    print(e.EXPECTED_BINARY_SHA256)
    node = ELFFile(io.BytesIO(data))
    frames = {r['start']:r for r in e.eh_frame_records(data)[1]}
    relative = {off:add for off,info,add in struct.iter_unpack('<QQq',
                node.get_section_by_name('.rela.dyn').data()) if info==8}
    deps = e.dependencies(cache)
    chrono = nested.chrono_deps(cache) if nested else None
    img,rows,targets,lo,end,cases,bad,_ = fmt.target.build(data)
    require((lo,end,cases,bad)==(0x46ef710,0x46f312f,12540,0),'#3912 arm decoder')
    prior = json.loads((HERE/'error.json').read_text(encoding="utf-8"))['matches']
    builds = []
    for separate in (False,True,True):
        with tempfile.TemporaryDirectory(dir=e.ROOT/'work') as tmp:
            source = model(separate) if nested is None else nested.source(model(True), separate)
            funcs,inputs = e.build(Path(tmp),deps,True,source,chrono,primitive,
                                   support_units if separate else None)
            if nested and separate:
                digits = nested.digit_pairs(Path(tmp))
        name, = [k for k in funcs if 'support..L1Error$u20$as$u20$core..fmt..Display' in k]
        (obj,sec), = funcs[name]
        body = sec.data()
        print('separate' if nested is None else 'paired',separate,len(body),digest(body))
        if not separate:
            if nested is not None:
                control = nested.negative(img, funcs, inputs)
                continue
            require(len(body)==14872,'merged control')
            control = dict(inputs=inputs,length=len(body),source=digest(body))
            continue
        records = e.compare(node,frames,relative,funcs,len(body))
        for key,row in records.items():
            require(row['body']==prior[key]['body'],'changed code '+key)
        adapter = records['0x46dd810']['symbol']
        require(e.relas(*funcs[adapter][0])[0][3]==name,'display callee')
        require(len(body)==end-lo and body==bytes.fromhex((generate.HERE/'rebuilt.hex').read_text(encoding="utf-8")),
                'independent #3912 body')
        symtab = obj.get_section_by_name('.symtab')
        table = fmt.verify_table(obj,symtab,name,targets,img)
        fields = fmt.bindings(obj,symtab,sec,img,rows)
        raw = img.read(lo,len(body))
        placed = fmt.place(body,fields)
        require(placed==raw,'placement')
        c = fmt.compare(body,raw,fields)
        require(c['relocation_qualified'] and c['non_relocation_bytes']==12495,'mask')
        for r in fields:
            r['destination'] += 1
            require(fmt.place(body,fields)!=raw,'binding shift')
            r['destination'] -= 1
        frame = frames[lo]
        details = dict(symbol=name,frame=frame,target=digest(raw),source=digest(body),
                       fields=fields,table=table,raw_equal=c['raw_equal_bytes'],
                       unwind=e.unwind(node,frame,name,obj,sec))
        if nested is None:
            builds.append(dict(inputs=inputs,display=details,matches=records))
        else:
            extra = nested.compare(node, frames, relative, funcs, fields, digits)
            parent = digest(json.dumps([details,records],sort_keys=True).encode())
            builds.append(dict(inputs=inputs,parent=parent,matches=extra))
        print('cap matches',len(records),'display',c['raw_equal_bytes'],len(fields),table)
    require(builds[0]==builds[1],'repeat')
    return json.dumps(dict(node115=e.EXPECTED_BINARY_SHA256,control=control,**builds[0]),sort_keys=True)+'\n'


if __name__ == '__main__':
    result = run(Path(sys.argv[1]).resolve())
    path = HERE/'display.json'
    if sys.argv[2:] == ['--write']:
        path.write_text(result, encoding="utf-8")
    require(result==path.read_text(encoding="utf-8"),'display replay')
    print('PASS two builds, 418 table entries, 596 bindings, 26 formatter identities')

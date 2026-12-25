"""Offline discriminant control, compiled after the comparison. No node bytes needed."""
import subprocess
import sys
from model import P, WORK, Path, require, roots, sha, field, only, struct
from capture import functions, relocations
from geometry42 import stack


def build(folder):
    require((folder/'groups.rs').is_file(),'run build.sh first')
    prefix = (WORK/'RE-009-node115-abci-field-loops/fixed.rs').read_text().split('#[cfg(small_payload)]')[0]
    source = (P/'normal.rs').read_text()
    original = 'f484: Field<[u8; 4], 614>,'
    require(source.count(original)==1,'Bridge2 probe field')
    m = roots()[0x44e7090]
    flag = 'f484: Field<bool, 614>,'
    pad = 'padding: [u8; 3],'
    for variant,decl,offset in [('padded',flag+pad,484),('moved',pad+flag,487)]:
        code = prefix+source.replace(original,decl)+f'''
const _: () = assert!(std::mem::offset_of!(Root44e7090, f484) == {offset});
const _: () = assert!(std::mem::size_of::<Root44e7090>() == 488);
'''
        (folder/(variant+'.rs')).write_text(code)
        obj = folder/(variant+'.o')
        subprocess.run(['rustc','+1.95.0','--edition=2024','-Copt-level=3','-Coverflow-checks=true',
                        '-Ccodegen-units=1','-Cllvm-args=-inline-threshold=50','--crate-type=lib',
                        '--emit=obj','-o',obj.name,variant+'.rs'],cwd=folder,check=True)
        _,o,s,b = only((item for item in functions([obj]) if item[0]=='visit_0x44e7090'),'probe')
        rels = relocations(o,s)
        require(rels==[field(f) for f in m['fields']], 'field identities')
        require(dict(stack(b))[offset]==0x188,'symbolic offset')
        _,j,add = o.relocations(s)[0x188]
        d = o.syms[j][2]
        require(add==-4 and sorted(o.relocations(d))==[24,32],'descriptor')
        require(struct.unpack_from('<QQ',o.section(d),8)==(1,1),'flag geometry')
        same = b.hex()==m['body']
        require(same==(offset==484),'padding position control')
        print(variant,'offset',offset,'one-byte descriptor +0x188',len(b),sha(b),'equal',same)


if __name__=='__main__':
    build(Path(sys.argv[1]).resolve())

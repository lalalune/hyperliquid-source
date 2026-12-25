"""Use the archive caller and implement its daily journal with the same tuple path as the table."""
from pathlib import Path
import subprocess
import sys

ROOT=Path('research/work-items')
SIB=(ROOT/'RE-009-i3910-archive-cross').resolve()


def edit(src, before, after):
    if src.count(before)!=1:
        raise ValueError(before)
    return src.replace(before,after)


def base(p):
    src=p.read_text()
    start=src.index('    pub fn write<T: Serialize>')
    end=src.index('    pub fn flush',start)
    method=edit(src[start:end], 'pub fn write<T: Serialize>(&mut self, now: NaiveDateTime, record: &T) {',
                'pub fn write_borrowed<T: Serialize>(&mut self, date: &chrono::DateTime<chrono::Utc>, record: &T) {\n        let now = date.naive_utc();')
    p.write_text(src[:start]+method+src[start:])


def project(p,mode):
    r=p.read_text()
    r=edit(r,'    sink: [u64; 22],','    sink: Option<base::records::Writer>,')
    r=r[:r.index('#[repr(C)]\nstruct Borrowed')]+'''#[no_mangle]
pub fn line_daily(
    log: &mut base::records::Liner,
    t: &chrono::NaiveDateTime,
    row: &(chrono::NaiveDateTime, &Block),
) {
    base::records::put(log, t, row)
}
'''+r[r.index('#[inline(never)]\n#[cold]'):]
    r=r[:r.index('    if s.sink[0]')]+'''    if let Some(writer) = &mut s.sink {
        let now = Utc::now().naive_utc();
        writer.write(now, &(now, e));
    }
'''+r[r.index('}\n#[no_mangle]\npub fn route'):]
    if mode in ('ref','unified','crates','local'):
        r=edit(r,'let now = Utc::now().naive_utc();\n        writer.write(now, &(now, e));',
                 'let now = Utc::now();\n        writer.write_borrowed(&now, &(now.naive_utc(), e));')
    elif mode=='dual':
        r=edit(r,'let now = Utc::now().naive_utc();\n        writer.write(now, &(now, e));',
                 'let now = Utc::now();\n        writer.write(now.naive_utc(), &(now.naive_utc(), e));')
    elif mode!='tuple':raise ValueError(mode)
    if mode in ('unified','crates','local'):
        r=edit(r,'use crate::row::{self, Archive, Place, Tracked};',
                 'use crate::row::{self, Archive};\nuse hashrow::{archive::Place, Tracked};')
        if mode in ('unified','local'):
            r=edit(r,'use hashrow::{archive::Place, Tracked};','use crate::hashrow::{self, archive::Place, Tracked};')
        r=r.replace('row::put_height','hashrow::put_height').replace('row::put_place','hashrow::put_place')
    p.write_text(r)


def hashrows(out,mode):
    import writers
    Path(out).mkdir()
    h=Path(out)/'hash'
    writers.compose(h,'natural')
    p=h/'row.rs'
    r=p.read_text().split('extern crate self as row;')[0]
    for fn in ('io_a','io_b','line_tx','line_height','put_block','more_block'):
        r=edit(r,'#[no_mangle]\npub fn '+fn, '#[export_name = "lookup_'+fn+'"]\npub fn '+fn)
    r=r.replace('use table::','use hashtable::')
    if mode in ('unified','local'):
        r=r.replace('//! Row writes 0x57c49f0 and 0x57c5120 of node #115, with stand-ins for the functions they call.', '')
    if mode=='local':
        for fn in ('put_height','put_place'):
            r=edit(r,'#[no_mangle]\npub fn '+fn, '#[inline(never)]\npub fn '+fn)
    p.write_text(r)



def main():
    support,out,clock,kind,units,mode=sys.argv[1:]
    script=(SIB/'link.sh').read_text().split('rustc "${flags[@]}" --crate-type=staticlib')[0]
    script=edit(script,'here=$(cd "$(dirname "$0")" && pwd)','here=$4\nclock=$5\nproject=$6\nmode=$7')
    script=edit(script,'shift 2','set -- "$3"')
    script=edit(script,'tikv_jemallocator chrono rmp_serde','tikv_jemallocator rmp_serde')
    script=edit(script,'units=24','flags+=(-L "dependency=$clock" --extern "chrono=$clock/libchrono.rlib")\nunits=24')
    if mode in ('ref','unified','crates','local'):
        script=edit(script,'rustc "${flags[@]}" --crate-type=rlib --crate-name=base',
                          'cp -R "$here/../RE-012-node115-tuple-line-writers/probe/base/src" base\npython3 -B "$project" base/records.rs\nrustc "${flags[@]}" --crate-type=rlib --crate-name=base')
        script=edit(script,'"$here/../RE-012-node115-tuple-line-writers/probe/base/src/lib.rs"','base/lib.rs')
    script+="""
python3 -B "$project" src/projection.rs "$mode"
mkdir objects
"""
    if mode in ('unified','crates','local'):
        hashrows(out,mode)
        script=edit(script, 'mkdir "$out"', 'test -d "$out"')
        script+="""
rustc "${flags[@]}" --crate-type=rlib --crate-name=hashtable -Ccodegen-units=16 -Clinker-plugin-lto hash/table.rs
flags+=(--extern "hashtable=$out/libhashtable.rlib")
if [ "$mode" != crates ]; then
    echo '#[path = "../hash/row.rs"] mod hashrow;' >>src/probe.rs
else
    rustc "${flags[@]}" --crate-type=rlib --crate-name=hashrow -Ccodegen-units=16 -Clinker-plugin-lto hash/row.rs
    flags+=(--extern "hashrow=$out/libhashrow.rlib")
fi
"""
    if kind=='library':
        script+="""
rustc "${flags[@]}" --crate-type=staticlib --crate-name=evm_ser -Ccodegen-units="$units" -Clto=thin src/probe.rs -o app.a
mapfile -t members < <(ar t app.a |grep -E '^app\\..*rcgu.o$')
(cd objects && ar x ../app.a "${members[@]}")
nm -S objects/*.o |grep -E ' [Tt] (route|.*put_(block|height|place)|.*3Utc3now)' |cut -c1-91
"""
    elif kind=='bin':
        script+="""
cat >>src/probe.rs <<'RS'
fn main() {
    std::hint::black_box((archive_roots(), projection::route as *const (), retain_exercise()));
}
RS
rustc "${flags[@]}" --crate-type=bin --crate-name=evm_ser -Ccodegen-units="$units" -Clto=thin -Csave-temps -Clink-arg=-Wl,--unresolved-symbols=ignore-all src/probe.rs -o app
cp app.*.rcgu.o objects/
nm -Sn app |grep -E ' [Tt] (route|.*put_(block|height|place)|.*3Utc3now)' |cut -c1-91
"""
    else:
        raise ValueError(kind)
    subprocess.run(['bash','-s','--',support,out,'cgu'+units,SIB,Path(clock).resolve(),Path(__file__).resolve(),mode],input=script,text=True,check=True)


if __name__=='__main__':
    if len(sys.argv)==2:base(Path(sys.argv[1]))
    elif len(sys.argv)==3:project(Path(sys.argv[1]),sys.argv[2])
    else:main()

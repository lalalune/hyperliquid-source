"""Link block-key and transaction-key writes to the typed tracker and journal."""
from pathlib import Path
import subprocess
import sys

SOURCE=Path('research/work-items')
ROW=SOURCE/'RE-009-i3910-archive-cross/row.rs'
JOINT=SOURCE/'RE-009-i3910-writer-match/joint/compose.py'


def replace(s,query,body):
    if s.count(query)!=1:
        raise ValueError(query)
    return s.replace(query,body)


def compose(folder,mode):
    folder.mkdir(exist_ok=False)
    subprocess.run([sys.executable,'-B',JOINT,folder,'typed'],check=True)
    tab=(folder/'table.rs').read_text()
    tab=replace(tab,'pub mod clock;','')
    (folder/'table.rs').write_text(tab)
    common=ROW.read_text()
    rs=(folder/'row.rs').read_text()
    rs=replace(rs,'clock::{utc_now, Utc}, ','')
    rs=replace(rs,'use tracker::*;', '''use tracker::*;
use chrono::{DateTime,Utc};
use serde::{Serialize,Serializer};
use std::marker::PhantomData;
use base::records::Writer;
#[inline]
fn utc_now() -> DateTime<Utc> { Utc::now() }
''')
    actual=common[common.index('pub enum Log'):common.index('#[no_mangle]\npub fn line_block')]
    actual=replace(actual,'pub table: Table<K, L>,','pub table: Table<K, L, V>,')
    actual+=common[common.index('#[no_mangle]\npub fn line_tx'):common.index('// The common row loop')]
    rs=rs[:rs.index('pub enum Log')]+actual+rs[rs.index('include!("put.rs");'):]
    rs=replace(rs,'fn two<K: Part + Ord, L: Part + Default, V: Clone>',
               'fn two<K: JournalKey + Ord, L: Part + Default + Serialize, V: Serialize>')
    rs=rs.replace('record(g, utc_now(), Logged','record(g, utc_now(), &Logged')
    rs=replace(rs,'row::put_height as *const () as usize,','''row::line_tx as *const () as usize, row::line_height as *const () as usize,
        row::put_height as *const () as usize,''')
    if mode=='keep':
        rs=replace(rs,'fn main() {','''fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<std::io::Error> as *const ());''')
    put=(folder/'put.rs').read_text()
    put=replace(put,'impl<K: Part + Ord, L: Part + Default + Ord, V: serde::Serialize + Clone>',
                'impl<K: JournalKey + Ord, L: Part + Default + Ord + Serialize, V: serde::Serialize>')
    put=replace(put,'record(log, utc_now(), Logged','record(log, utc_now(), &Logged')
    (folder/'put.rs').write_text(put)
    (folder/'row.rs').write_text(rs)


if __name__=='__main__':
    compose(Path(sys.argv[1]),sys.argv[2])

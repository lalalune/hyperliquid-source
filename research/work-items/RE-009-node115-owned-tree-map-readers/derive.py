"""derive.py family DEST: copy the RE-002-node115-serde-family-b harness with two changes of source shape.

* the large side of `L1Map` becomes a transparent wrapper whose own `Drop` frees the tree;
* `DateTime::unix_millis` moves to the upstream crate, where the node also has it (0x1567990).
"""
import re
import shutil
import sys
from pathlib import Path
ITEMS = Path(__file__).resolve().parents[1]
SOURCES = {'family': 'RE-002-node115-serde-family-b/harness'}
src, dst = ITEMS/SOURCES[sys.argv[1]], Path(sys.argv[2])
shutil.copytree(src,dst,ignore=shutil.ignore_patterns('target'))
m=dst/'Cargo.toml'; R=src.resolve()
m.write_text(re.sub(r'path = "((?:\.\./)+[^"]+)"',lambda k:f'path = "{(R/k[1]).resolve()}"',m.read_text()))
p=dst/'l/src/lib.rs'; t=p.read_text()
def rep(t,a,b,n=1):
    assert t.count(a)==n,(a,t.count(a)); return t.replace(a,b)
t=rep(t,'Large(BTreeMap<K, V>)','Large(Tree<K, V>)')
t=rep(t,'Store::Large(rows.into_iter().collect())','Store::Large(Tree(std::mem::ManuallyDrop::new(rows.into_iter().collect())))')
t+='''
/// The large side of `L1Map`. The wrapper frees the tree through its own `Drop`.
#[repr(transparent)]
struct Tree<K, V>(std::mem::ManuallyDrop<BTreeMap<K, V>>);
impl<K, V> Drop for Tree<K, V> {
    #[allow(unsafe_code)]
    fn drop(&mut self) { unsafe { std::mem::ManuallyDrop::drop(&mut self.0) } }
}
'''
p.write_text(t)

a="""#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct DateTime { date: std::num::NonZeroI32, secs: u32, nanos: u32 }
"""
t=rep(t,a,"""pub use alt_u256::DateTime;
/// The timestamp of the clock crate with this crate's reader.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] #[repr(transparent)] pub struct Stamp(pub DateTime);
""")
t=re.sub(r'impl Default for DateTime \{\s*fn default\(\) -> Self \{ (DateTime \{.*?\}) \}\s*\}',r'impl Default for Stamp { fn default() -> Self { Stamp(\1) } }',t,count=1,flags=re.S)
assert 'impl Default for Stamp' in t
t=rep(t,"impl<'de> Deserialize<'de> for DateTime {","impl<'de> Deserialize<'de> for Stamp {")
t=rep(t,'type Value = DateTime;','type Value = Stamp;')
t=rep(t,'Result<DateTime, E> { parse_date_time(v)','Result<Stamp, E> { parse_date_time(v).map(Stamp)')
t=rep(t,'pub struct InnerTime(DateTime)','pub struct InnerTime(Stamp)')
p.write_text(t)
q=dst/'l/src/misc.rs'
if q.exists():
    s=q.read_text()
    i=s.index('static FIRST_YEAR'); j=s.index('fn every_three_seconds')
    s=s[:i]+'static FIRST_YEAR: DateTime = DateTime { date: std::num::NonZeroI32::new(0xf6601b).unwrap(), secs: 0, nanos: 0 };\n'+s[j:]
    q.write_text(s)
for f in (dst/'l/src').glob('*.rs'):
    s=f.read_text()
    f.write_text(re.sub(r'InnerTime\((DateTime \{[^{}]*(?:\{[^{}]*\}[^{}]*)*\})\)',r'InnerTime(Stamp(\1))',s))
u=dst/'u/src/lib.rs'
u.write_text(u.read_text()+"""
/// `chrono::NaiveDateTime` as callers see it: 12 bytes with a nonzero date word.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct DateTime { pub date: std::num::NonZeroI32, pub secs: u32, pub nanos: u32 }
impl DateTime {
    /// Milliseconds since 1970; earlier times count as zero. The real function lives in an upstream crate as well.
    #[inline(never)]
    pub fn unix_millis(&self) -> u64 {
        let year = (self.date.get() >> 13) as i64;
        let days = year * 1461 / 4 - year / 100 + year / 400 + ((self.date.get() >> 4) & 0x1ff) as i64 - 719_528;
        ((days * 86_400 + self.secs as i64) * 1_000 + (self.nanos / 1_000_000) as i64).max(0) as u64
    }
}
""")

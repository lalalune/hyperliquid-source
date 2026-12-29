"""Compare the third-store branch, callback and final result with static #115."""
import itertools
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, "tools")
import vault_amount_helper115 as v

print("RE-010 #3925", v.SHA256)
image = v.load_image()
h = v.Harness(image)
stores = [(v.Store("tree"), "tree(&[])")]
for first in (0, 1):
    keys = list(range(first, first + 25))
    root = v.Tree([keys[8], keys[17]], kids=[
        v.Tree(keys[:8]), v.Tree(keys[9:17]), v.Tree(keys[18:])])
    stores.append((v.Store("tree", root=root, height=1), f"tree(&{keys})"))
    stores.append((v.Store("tree", root=v.Tree([first])), f"tree(&[{first}])"))
    for head, size in itertools.product((0, 2, 4), (0, 1, 4, 5)):
        rows = [(key, 888) for key in keys[:size]]
        stores.append((v.Store("deque", rows, 5, head), f"ring({head},&{keys[:size]})"))

maximum = 2**64 - 1
lines = []
counts = [0, 0]
for (store, expr), start, selected, flag in itertools.product(
        stores, (-13, 2**63 - 1), (None, 99, maximum), (0, 1, 2, 255)):
    held = v.Store("none") if selected is None else v.Store("deque", [(0, selected)], 1)
    fallback = v.Store("tree", root=v.Tree([0], [301]))
    case = v.Case("bonus", bytes(range(20)), start, 41, 0, held, fallback,
                  0, store, 0, flag, 101)
    result, log = h.run(case)
    assert result[0] == "ret"
    calls = sum(event[0] == "extra" for event in log)
    counts[calls] += 1
    events = ",".join({v.LOC_SUM:"AmountOverflow::Sum", v.LOC_TOTAL:"AmountOverflow::Total"}[e[1]]
                      for e in log if e[0] == "overflow")
    arg = "None" if selected is None else f"Some({selected})"
    lines.append(f"check({expr},{start},{arg},{flag},{calls},{v.signed(result[1])},&[{events}]);")

for addr, replacement in [(0x44a9665, 0x75), (0x44a9690, 2), (0x44a9638, 0x75)]:
    store = stores[2 if addr == 0x44a9638 else 4][0]
    case = v.Case("mutation", bytes(20), 0, 0, 0, v.Store("deque"), fallback,
                  0, store, 0, 2, 101)
    orig = h.run(case)[0]
    changed = v.Harness(image, {addr:replacement}).run(case)[0]
    print(hex(addr), orig, "->", changed)
    assert orig != changed

code = """
use vaults::amount::*;
use std::collections::{BTreeMap,VecDeque};
enum Owned {Ring(VecDeque<[u64;5]>), Tree(BTreeMap<u64,[u64;4]>)}
fn ring(head:usize,keys:&[u64])->Owned {
    let mut q=VecDeque::with_capacity(5);
    q.resize(head,[0;5]);
    for _ in 0..head { q.pop_front(); }
    for &k in keys { q.push_back([k,888,1,2,3]); }
    assert_eq!(q.as_slices().0.len(),keys.len().min(5-head));
    Owned::Ring(q)
}
fn tree(keys:&[u64])->Owned {
    Owned::Tree(keys.iter().map(|&k|(k,[888,1,2,3])).collect())
}
fn check(s:Owned,start:i64,held:Option<u64>,flag:u8,calls:usize,expected:i64,events:&[AmountOverflow]){
    let bonus=match &s {Owned::Ring(q)=>BonusStore::Deque(q),Owned::Tree(t)=>BonusStore::Tree(t)};
    let rows=VecDeque::from([[0,held.unwrap_or(37),0,0]]);
    let default=BTreeMap::from([(0,[301,0,0])]);
    let cell=ConversionCell{start,items:&[]};
    let mut n=0;
    let (result,_)=vault_amount_from_stores(Some(cell),ConversionCell{start:41,..cell},&[],
        held.map(|_|HeldStore::Deque(&rows)),HeldStore::Tree(&default),bonus,
        ||{n+=1;(flag,101)}).unwrap();
    assert_eq!(n,calls);
    assert_eq!(result.value,expected);
    assert_eq!(result.overflows,events);
}
fn main(){
""" + "\n".join(lines) + "\n}"
with tempfile.TemporaryDirectory() as tmp:
    path = Path(tmp)
    (path/"check.rs").write_text(code, encoding="utf-8")
    subprocess.run(["rustc","--edition=2021",str(path/"check.rs"),"-o",str(path/"check"),
                    "-L","dependency=work/vault/debug/deps","--extern","vaults=work/vault/debug/libvaults.rlib"],check=True)
    subprocess.run([path/"check"],check=True)
    print(len(lines), "passed, skipped/called", counts)

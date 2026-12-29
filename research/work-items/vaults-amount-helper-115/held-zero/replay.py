"""Static #115 second-store differential. Run from repository root."""
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, "tools")
import vault_amount_helper115 as v

print("RE-010 #3925", v.SHA256)
image = v.load_image()


class Held(v.Harness):
    def on_map3(self, machine):
        self.held = machine.regs[v.R13]
        super().on_map3(machine)


h = Held(image)
maximum = 2**64 - 1
empty = v.Store("deque")
fallback = v.Store("deque", [(0, 713)], 1)
fixtures = []
for cap in (1, 3, 8):
    for head in range(cap):
        for size in range(cap + 1):
            for hit in (False, True):
                pairs = [(i + int(not hit), maximum - 100*i) for i in range(size)]
                fixtures.append((v.Store("deque", pairs, cap, head),
                                 f"ring({cap},{head},&{pairs})"))
for keys in ([], [0], [maximum], [0, 1, maximum], list(range(25)), list(range(1, 26))):
    pairs = [(key, 300 + i) for i, key in enumerate(keys)]
    def leaf(rows):
        return v.Tree([k for k, _ in rows], [x for _, x in rows])
    root = leaf(pairs)
    deep = len(keys) > 11
    if deep:
        root = leaf([pairs[8], pairs[17]])
        root.kids = [leaf(pairs[:8]), leaf(pairs[9:17]), leaf(pairs[18:])]
    fixtures.append((v.Store("tree", root=root, height=int(deep)), f"tree(&{pairs})"))
fixtures.append((v.Store("tree"), "tree(&[])"))

lines = []
for store, expression in fixtures:
    for present in (True, False):
        case = v.Case("held", bytes(range(20)), 13, 0, 0,
                      store if present else v.Store("none"), fallback if present else store,
                      0, empty, 0, 0, 0)
        outcome, events = h.run(case)
        assert outcome[0] == "ret" and not any(e[0] == "overflow" for e in events)
        lines.append(f"check({expression},{str(present).lower()},{h.held},{v.signed(outcome[1])});")
for store, va, byte in [(fallback, 0x44a95ad, 16), (fixtures[-3][0], 0x44a95b6, 80)]:
    bad = Held(image, {va: byte})
    case = v.Case("control", bytes(20), 13, 0, 0, store, empty, 0, empty, 0, 0, 0)
    before = h.run(case)[0]
    after = bad.run(case)[0]
    assert before != after
    print(hex(va), before, "->", after)

code = """
use vaults::amount::*;
use std::collections::{BTreeMap,VecDeque};
enum Owned { Ring(VecDeque<[u64;4]>), Tree(BTreeMap<u64,[u64;3]>) }
fn ring(cap:usize,head:usize,items:&[(u64,u64)])->Owned {
    let mut q=VecDeque::with_capacity(cap);
    q.resize(head,[0;4]);
    for _ in 0..head { q.pop_front(); }
    for &(k,n) in items { q.push_back([k,n,19,21]); }
    assert_eq!(q.as_slices().0.len(),items.len().min(cap-head));
    Owned::Ring(q)
}
fn tree(items:&[(u64,u64)])->Owned {
    Owned::Tree(items.iter().map(|&(k,n)|(k,[n,19,21])).collect())
}
fn check(s:Owned,present:bool,expected:u64,value:i64) {
    let store=match &s {Owned::Ring(q)=>HeldStore::Deque(q),Owned::Tree(t)=>HeldStore::Tree(t)};
    let other=VecDeque::from([[0,713,0,0]]);
    let held=held_amount(present.then_some(store),if present {HeldStore::Deque(&other)} else {store});
    assert_eq!(held,expected);
    let a=vault_amount_from_rows(None,ConversionCell{start:13,items:&[]},&[],held,None).unwrap().0;
    assert_eq!(a.value,value);
    assert!(a.overflows.is_empty());
}
fn main(){
""" + "\n".join(lines) + "\n}"
with tempfile.TemporaryDirectory() as t:
    path = Path(t)
    (path/"check.rs").write_text(code, encoding="utf-8")
    subprocess.run(["rustc","--edition=2021",str(path/"check.rs"),"-o",str(path/"check"),
                    "-L","dependency=work/vault/debug/deps","--extern","vaults=work/vault/debug/libvaults.rlib"],check=True)
    subprocess.run([path/"check"],check=True)
    print(len(lines), "held and amount checks passed")

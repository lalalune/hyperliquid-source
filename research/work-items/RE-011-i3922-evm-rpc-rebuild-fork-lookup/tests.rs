// MIT. Synthetic model controls; no native execution.
#[path = "candidate.rs"] mod candidate;
use candidate::*;
use std::cell::Cell;
use std::rc::Rc;
use std::panic::{catch_unwind, AssertUnwindSafe};
struct Named { name: String, calls: Rc<Cell<usize>>, drops: Rc<Cell<usize>>, panic_name: bool, panic_drop: bool }
impl ForkName for Named {
    fn name(&self) -> &str {
        self.calls.set(self.calls.get()+1);
        if self.panic_name { panic!("injected name failure") }
        &self.name
    }
}
impl Drop for Named {
    fn drop(&mut self) {
        self.drops.set(self.drops.get()+1);
        if self.panic_drop { panic!("injected destructor failure") }
    }
}
fn condition(i: usize) -> Condition {
    let v = [i as u64, 0, u64::MAX, (i as u64).rotate_left(31), 0x123456789abcdef0, !(i as u64)];
    match i%6 { 0=>Condition::A(v),1=>Condition::B(v),2=>Condition::C(v),3=>Condition::D(v),4=>Condition::E(v),_=>Condition::F(v) }
}
#[test]
fn string_boundaries_and_multilevel_maps() {
    let mut cases=0;
    for n in [0,1,2,6,11,12,13,64,128,1024] {
        let mut rows:Vec<(&'static str,Condition)> = (0..n).map(|i| {
            let key: &'static str = Box::leak(format!("fork-{i:05}").into_boxed_str());
            (key,condition(i))
        }).collect();
        if n>0 { for key in ["", "\0", "a", "aa", "a\0", "é", "😀", "\u{10ffff}"] { rows.push((key,condition(rows.len()))); } }
        let mut map=ForkMap{prefix:[usize::MAX,0,0x115],conditions:Default::default()};
        // Non-sorted insertion avoids relying on one tree shape.
        for row in rows.iter().rev() { map.conditions.insert(row.0,row.1); }
        let queries:Vec<String> = rows.iter().flat_map(|(k,_)| [k.to_string(),format!("{k}\0"),format!("{k}x")]).chain(["before".into(),"zzzz".into(),"".into()]).collect();
        for key in queries {
            // Linear byte-equality oracle, independent of tree traversal.
            let expected=rows.iter().find(|(k,_)|k.as_bytes()==key.as_bytes()).map(|(_,v)|*v);
            let calls=Rc::new(Cell::new(0));let drops=Rc::new(Cell::new(0));
            let result=fork_lookup(&map,Box::new(Named{name:key,calls:calls.clone(),drops:drops.clone(),panic_name:false,panic_drop:false}));
            assert_eq!(result,expected); assert_eq!(calls.get(),1);assert_eq!(drops.get(),1);
            cases+=1;
        }
        assert_eq!(map.conditions.len(),rows.len());
    }
    println!("lookup cases {cases}");
}
#[test]
fn errors_release_owned_name_once() {
    for (panic_name,panic_drop) in [(true,false),(false,true)] {
        for present in [false,true] {
            let calls=Rc::new(Cell::new(0));let drops=Rc::new(Cell::new(0));
            let mut map=ForkMap{prefix:[0;3],conditions:Default::default()};
            if present { map.conditions.insert("fork",condition(4)); }
            let result=catch_unwind(AssertUnwindSafe(||fork_lookup(&map,Box::new(Named{name:"fork".into(),calls:calls.clone(),drops:drops.clone(),panic_name,panic_drop}))));
            assert!(result.is_err()); assert_eq!(calls.get(),1);assert_eq!(drops.get(),1);
            assert_eq!(map.conditions.len(),usize::from(present));
        }
    }
}
struct Zero;
impl ForkName for Zero { fn name(&self)->&str { "" } }
#[repr(align(64))]
struct Aligned(u64);
impl ForkName for Aligned { fn name(&self)->&str { assert_eq!(self.0, 115); "" } }
#[test]
fn layout_and_zero_sized_owners() {
    assert_eq!(std::mem::size_of::<Condition>(),56);
    assert_eq!(std::mem::size_of::<Option<Condition>>(),56);
    assert_eq!(std::mem::offset_of!(ForkMap,conditions),24);
    let map=ForkMap{prefix:[0;3],conditions:Default::default()};
    assert_eq!(fork_lookup(&map,Box::new(Zero)),None);
    assert_eq!(fork_lookup(&map,Box::new(Aligned(115))),None);
}

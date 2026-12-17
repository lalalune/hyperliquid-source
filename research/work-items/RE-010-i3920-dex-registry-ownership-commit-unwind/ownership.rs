// MIT. Independently authored logical ownership fixture, not an ABI/codegen match.
// Faults represent an unwind crossing an actual growth-call boundary. They do
// not assert allocator failures unwind in the target. Destructors here return.
use std::{cell::RefCell, rc::Rc};
type Log = Rc<RefCell<Vec<&'static str>>>;
struct Row { name: &'static str, log: Log }
impl Drop for Row { fn drop(&mut self) { self.log.borrow_mut().push(self.name); } }
struct PairBox { log: Log }
impl Drop for PairBox { fn drop(&mut self) { self.log.borrow_mut().push("box"); } }
#[derive(Clone, Copy, PartialEq)]
enum Stop { None, FirstGrowth, SecondGrowth }
fn commit(ch: &mut Vec<Row>, pd: &mut Vec<Row>, pdi: usize, stop: Stop, log: &Log) -> Result<usize,u16> {
    // Drop ordering is intentional: remaining row(s), then allocation shell.
    let allocation = Box::new(PairBox { log: log.clone() });
    let staged_pd = Row { name: "new-pd", log: log.clone() };
    let staged_ch = Row { name: "new-ch", log: log.clone() };
    if pdi != ch.len() {
        drop(staged_ch); drop(staged_pd); drop(allocation);
        return Err(0x194);
    }
    if stop == Stop::FirstGrowth { panic!("synthetic first-growth unwind"); }
    ch.push(staged_ch);
    if stop == Stop::SecondGrowth { panic!("synthetic second-growth unwind"); }
    pd.push(staged_pd);
    drop(allocation);
    Ok(pdi)
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::{catch_unwind, AssertUnwindSafe};
    fn state(c:usize,p:usize)->(Vec<Row>,Vec<Row>,Log) {
        let log=Rc::new(RefCell::new(vec![]));
        let ch=(0..c).map(|_|Row{name:"old-ch",log:log.clone()}).collect();
        let pd=(0..p).map(|_|Row{name:"old-pd",log:log.clone()}).collect();
        (ch,pd,log)
    }
    #[test] fn first_growth_keeps_both_vectors_and_drops_both_rows() {
        for c in 0..5 { for p in 0..5 {
            let(mut ch,mut pd,log)=state(c,p);
            let r=catch_unwind(AssertUnwindSafe(||commit(&mut ch,&mut pd,c,Stop::FirstGrowth,&log)));
            assert!(r.is_err());assert_eq!((ch.len(),pd.len()),(c,p));
            assert_eq!(*log.borrow(),["new-ch","new-pd","box"]);
        }}
    }
    #[test] fn second_growth_keeps_committed_ch_and_drops_only_pd() {
        for c in 0..5 { for p in 0..5 {
            let(mut ch,mut pd,log)=state(c,p);
            let r=catch_unwind(AssertUnwindSafe(||commit(&mut ch,&mut pd,c,Stop::SecondGrowth,&log)));
            assert!(r.is_err());assert_eq!((ch.len(),pd.len()),(c+1,p));
            assert_eq!(ch[c].name,"new-ch");
            assert_eq!(*log.borrow(),["new-pd","box"]);
        }}
    }
    #[test] fn success_preserves_alignment_iff_preexisting_lengths_equal() {
        for c in 0..5 { for p in 0..5 {
            let(mut ch,mut pd,log)=state(c,p);
            assert_eq!(commit(&mut ch,&mut pd,c,Stop::None,&log),Ok(c));
            assert_eq!((ch.len(),pd.len()),(c+1,p+1));
            assert_eq!(ch[c].name,"new-ch");assert_eq!(pd[p].name,"new-pd");
            assert_eq!(ch.len()==pd.len(),c==p);
            assert_eq!(*log.borrow(),["box"]);
        }}
    }
    #[test] fn mismatch_checks_only_ch_length_and_precedes_growth() {
        for c in 0..5 { for p in 0..5 { for id in [c+1,usize::MAX] {
            let(mut ch,mut pd,log)=state(c,p);
            assert_eq!(commit(&mut ch,&mut pd,id,Stop::FirstGrowth,&log),Err(0x194));
            assert_eq!((ch.len(),pd.len()),(c,p));
            assert_eq!(*log.borrow(),["new-ch","new-pd","box"]);
        }}}
    }
    #[test] fn existing_selector_is_an_unchecked_scalar_passthrough() {
        // Separate target branch 0x38b456d -> 0x38b4652 never loads registry.
        fn existing(id:usize)->Result<usize,u16>{Ok(id)}
        for id in [0,1,9999,10000,usize::MAX] {assert_eq!(existing(id),Ok(id));}
    }
}

//! MIT. Independently authored ownership/cursor model for 0x5b83370.
//! Callback internals, allocator growth policy and native layout are abstract.
#![forbid(unsafe_code)]
#[derive(Clone, Copy, Debug, PartialEq)]
enum Item { Skip, Value(usize), Unwind }
#[derive(Debug, PartialEq)]
struct ResultTrace { cursor: usize, visits: usize, published: Vec<usize>, dropped: Vec<usize>, allocation: usize, pending_drop: bool }
fn collect(input: &[Item], fail_alloc: bool, fail_grow: bool) -> ResultTrace {
    let mut t=ResultTrace {cursor:0,visits:0,published:vec![],dropped:vec![],allocation:0,pending_drop:false};
    let first=loop {
        if t.cursor==input.len() {return t}
        let item=input[t.cursor];t.cursor+=1;t.visits+=1;
        match item {Item::Skip=>{},Item::Unwind=>return t,Item::Value(v)=>break v}
    };
    if fail_alloc {t.dropped.push(first);t.pending_drop=true;return t}
    t.allocation=4*168;t.published.push(first);
    // Copy remaining iterator state: original cursor stays after first acceptance.
    for item in &input[t.cursor..] {
        t.visits+=1;
        match *item {
            Item::Skip=>{},
            Item::Unwind=>{t.dropped.append(&mut t.published);return t},
            Item::Value(v)=>{
                if t.published.len()==4 && fail_grow {
                    t.dropped.push(v);t.pending_drop=true;
                    t.dropped.append(&mut t.published);return t
                }
                // Growth succeeds abstractly. No post-growth capacity is claimed.
                t.published.push(v);
            }
        }
    }
    t
}
#[test] fn all_skip_value_patterns() {
    for n in 0..=9 {for bits in 0..(1usize<<n) {
        let input:Vec<_>=(0..n).map(|i|if bits&(1<<i)==0 {Item::Skip} else {Item::Value(i)}).collect();
        let got=collect(&input,false,false);
        let values:Vec<_>=(0..n).filter(|i|bits&(1<<i)!=0).collect();
        assert_eq!(got.cursor,values.first().map_or(n,|i|i+1));
        assert_eq!(got.visits,n);assert_eq!(got.published,values);assert!(got.dropped.is_empty());
        assert_eq!(got.allocation,if values.is_empty(){0}else{672});
    }}
}
#[test] fn callback_unwind_before_and_after_first_value() {
    for n in 1..=7 {for bits in 0..(1usize<<n) {for fail in 0..n {
        let input:Vec<_>=(0..n).map(|i|if i==fail {Item::Unwind} else if bits&(1<<i)==0 {Item::Skip} else {Item::Value(i)}).collect();
        let got=collect(&input,false,false);
        let prior:Vec<_>=(0..fail).filter(|i|bits&(1<<i)!=0).collect();
        assert_eq!(got.cursor,prior.first().map_or(fail+1,|i|i+1));
        assert_eq!(got.visits,fail+1);assert_eq!(got.dropped,prior);assert!(got.published.is_empty());assert!(!got.pending_drop);
    }}}
}
#[test] fn first_allocation_error_drops_only_pending() {
    for prefix in 0..8 {
        let mut input=vec![Item::Skip;prefix];input.extend([Item::Value(71),Item::Value(72)]);
        let got=collect(&input,true,false);
        assert_eq!(got.cursor,prefix+1);assert_eq!(got.visits,prefix+1);assert_eq!(got.dropped,vec![71]);assert!(got.pending_drop);assert_eq!(got.allocation,0);
    }
}
#[test] fn grow_error_drops_pending_before_initialized_prefix() {
    let input=[Item::Skip,Item::Value(10),Item::Skip,Item::Value(20),Item::Value(30),Item::Value(40),Item::Skip,Item::Value(50),Item::Value(60)];
    let got=collect(&input,false,true);
    assert_eq!(got.cursor,2);assert_eq!(got.visits,8);assert_eq!(got.dropped,vec![50,10,20,30,40]);assert!(got.published.is_empty());assert!(got.pending_drop);
    assert_eq!(collect(&input[..7],false,true).published,vec![10,20,30,40]);
}
#[test] fn sentinel_is_exact_not_signed_predicate() {
    let none=0x8000000000000000u64;
    for tag in [0,1,none-1,none,none+1,u64::MAX] {
        let input=[if tag==none {Item::Skip} else {Item::Value(1)}];
        assert_eq!(collect(&input,false,false).published.len(),usize::from(tag!=none));
    }
}

use super::*;
fn row(i: usize) -> Receipt {
    Receipt { payload: Payload((0..i%17).map(|j| (i+j) as u8).collect()),
        cumulative: [0, 1, (1u64<<53)+1, 1u64<<63, u64::MAX][i%5],
        field32: i as u8, field33: !(i as u8) }
}
#[test]
fn layout_and_all_subranges() {
    assert_eq!(std::mem::size_of::<Receipt>(),40);
    assert_eq!(std::mem::align_of::<Receipt>(),8);
    assert_eq!(std::mem::offset_of!(Receipt, cumulative),24);
    assert_eq!(std::mem::offset_of!(Receipt, field32),32);
    assert_eq!(std::mem::offset_of!(Receipt, field33),33);
    HOOK.with(|h| *h.borrow_mut()=(usize::MAX,0,0));
    let rows: Vec<_> = (0..=256).map(row).collect();
    let mut cases=0;
    for start in 0..=rows.len() {
        for end in start..=rows.len() {
            let mut iter=rows.iter();
            for _ in 0..start { iter.next(); }
            for _ in end..rows.len() { iter.next_back(); }
            let mut out=receipt_clone(iter);
            assert_eq!(out,rows[start..end]);
            for (a,b) in out.iter_mut().zip(&rows[start..end]) {
                if !a.payload.0.is_empty() {
                    assert_ne!(a.payload.0.as_ptr(),b.payload.0.as_ptr());
                    a.payload.0[0]^=255;
                    assert_ne!(a.payload.0[0],b.payload.0[0]);
                }
            }
            cases+=1;
        }
    }
    assert_eq!(cases,33411);
}
#[test]
fn failure_drops_only_completed_prefix() {
    for n in 1..=33 {
        let input: Vec<_>=(0..n).map(row).collect();
        for fail in 0..n {
            HOOK.with(|h| *h.borrow_mut()=(fail,0,0));
            assert!(std::panic::catch_unwind(|| receipt_clone(input.iter())).is_err());
            HOOK.with(|h| { let v=*h.borrow(); assert_eq!(v.1,fail); assert_eq!(v.2,fail); });
            for (i,r) in input.iter().enumerate() {
                assert_eq!(r.cumulative,[0,1,(1u64<<53)+1,1u64<<63,u64::MAX][i%5]);
                assert_eq!(r.payload.0,(0..i%17).map(|j|(i+j) as u8).collect::<Vec<_>>());
            }
        }
        HOOK.with(|h| *h.borrow_mut()=(usize::MAX,0,0));
    }
}

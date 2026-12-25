use super::*;
use std::collections::{BTreeMap,VecDeque};
const HALF:u64=SCALE/2;
fn reserve(ltv:Option<u64>,price:u64,borrow:u64,supply:u64)->Reserve{
    let side=|index|Side{shares:0,unread:[0;2],index};
    Reserve{ltv,price,unread:[0;5],borrow:side(borrow),supply:side(supply),tail:[0;6]}
}
fn position(borrow:u64,supply:u64)->Position{
    Position{borrow:Leg{carried:u64::MAX,shares:borrow},supply:Leg{carried:u64::MAX,shares:supply}}
}
fn small<V>(v:Vec<(u64,V)>)->L1Map<u64,V>{L1Map::Small(VecDeque::from(v))}
fn large<V>(v:Vec<(u64,V)>)->L1Map<u64,V>{L1Map::Large(BTreeMap::from_iter(v))}
fn sums(s:Summary)->[u64;6]{[s.borrowed.0,s.supplied.0,s.a.0,s.b.0,s.c.0,s.plain.0]}
// Zero decimals and price 100 leave a wei amount unchanged as a value.
fn meta()->Meta{Meta::new(&[(0,0),(0,0),(0,1)])}

#[test]
fn legs_and_three_fractions(){
    for f in [small::<Position>,large::<Position>]{
        let m=f(vec![(0,position(300,10_000))]);
        let r=small(vec![(0,reserve(Some(HALF),100,SCALE,SCALE))]);
        // 1/2, then 3/4, then 5/6 rounded down.
        assert_eq!(sums(two(&m,&r,&meta()).unwrap()),[300,10_000,5_000,7_500,8_333,0]);
    }
}
#[test]
fn low_fraction_uses_the_other_branch(){
    let m=small(vec![(0,position(0,10_000))]);
    let r=large(vec![(0,reserve(Some(SCALE/4),100,SCALE,SCALE))]);
    // 1/4, then 2/5, then 1/2. Halfway to one would be 5/8 and 3/4.
    assert_eq!(sums(two(&m,&r,&meta()).unwrap()),[0,10_000,2_500,4_000,5_000,0]);
}
#[test]
fn branch_boundary(){
    for (l,b,c) in [(HALF-1,66_666_666_666_665,74_999_999_999_999),(HALF,75_000_000_000_000,83_333_333_333_333)]{
        // The low side is 2l/(1+l) and 3l/(1+2l) and jumps at one half.
        assert_eq!((a2(l),a3(l)),(b,c));
    }
}
#[test]
fn no_fraction_goes_to_plain_and_borrow_still_counts(){
    let m=small(vec![(0,position(7,40)),(1,position(1,2))]);
    let r=small(vec![(0,reserve(None,100,SCALE,SCALE)),(1,reserve(Some(0),100,SCALE,SCALE))]);
    assert_eq!(sums(two(&m,&r,&meta()).unwrap()),[8,2,0,0,0,40]);
}
#[test]
fn skipped_token_keeps_legs_and_drops_fractions(){
    let m=small(vec![(0,position(3,100)),(1,position(5,200))]);
    let r=small(vec![(0,reserve(Some(HALF),100,SCALE,SCALE)),(1,reserve(Some(HALF),100,SCALE,SCALE))]);
    assert_eq!(sums(one(&m,&r,&meta(),Some(1)).unwrap()),[8,300,50,75,83,0]);
    assert_eq!(sums(one(&m,&r,&meta(),Some(0)).unwrap()),[8,300,100,150,166,0]);
    assert_eq!(one(&m,&r,&meta(),Some(2)).unwrap(),two(&m,&r,&meta()).unwrap());
}
#[test]
fn borrow_rounds_up_twice_and_supply_down_twice(){
    // 3 shares at 3/2 are 4.5 wei. One wei decimal divides by ten.
    let m=small(vec![(2,position(3,3))]);
    let r=small(vec![(2,reserve(Some(HALF),100,SCALE/2*3,SCALE/2*3))]);
    assert_eq!(sums(two(&m,&r,&meta()).unwrap()),[1,0,0,0,0,0]);
    let m=small(vec![(0,position(3,3))]);
    let r=small(vec![(0,reserve(None,100,SCALE/2*3,SCALE/2*3))]);
    assert_eq!(sums(two(&m,&r,&meta()).unwrap()),[5,0,0,0,0,4]);
}
#[test]
fn errors(){
    let r=||small(vec![(0,reserve(Some(HALF),100,SCALE,SCALE))]);
    let err=|m:Position,r:&L1Map<u64,Reserve>|two(&small(vec![(0,m)]),r,&meta()).unwrap_err() as u8;
    assert_eq!(two(&small(vec![(1,position(0,0))]),&r(),&meta()).unwrap_err() as u8,9);
    assert_eq!(err(position(0,0),&large(vec![])),9);
    // Product divided by one exceeds u64.
    assert_eq!(err(position(0,u64::MAX),&small(vec![(0,reserve(None,100,SCALE,2*SCALE))])),3);
    // Values at or above u64::MAX/100 are refused.
    assert_eq!(err(position(0,u64::MAX/100),&r()),7);
    assert_eq!(err(position(u64::MAX/100,0),&r()),7);
    let top=u64::MAX/100-1;
    assert_eq!(sums(two(&small(vec![(0,position(top,0))]),&r(),&meta()).unwrap()),[top,0,0,0,0,0]);
}
#[test]
fn empty_is_zero(){
    assert_eq!(sums(two(&small(vec![]),&large(vec![]),&meta()).unwrap()),[0;6]);
    assert_eq!(sums(two(&large(vec![]),&small(vec![]),&meta()).unwrap()),[0;6]);
}

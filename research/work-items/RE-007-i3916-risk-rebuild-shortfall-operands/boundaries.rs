// MIT. Boundary checks for the existing independently authored reconstruction.
use book::{Leverage, Position, EVENTS};
use margin::{oracle::{Oracle, Row}, qty::Signed, state::UserState};
use rows::{AssetMap, Positions};
use std::collections::{BTreeMap, VecDeque};
use std::num::NonZeroU32;
fn position(mode:u32, leverage:u32, balance:i64, size:i64)->Position {
    Position { leverage: Leverage {mode, by:NonZeroU32::new(leverage).unwrap(), raw_usd:balance}, size, words:[0;5] }
}
fn oracle(price:u64)->Oracle { Oracle { rows:vec![Row {prefix:[0;4], mark:price, suffix:[0;7]}] } }
fn states(balance:i64, entries:&[(u64,Position)])->[UserState;2] {
    [AssetMap::Flat(VecDeque::from(entries.to_vec())), AssetMap::Tree(BTreeMap::from_iter(entries.iter().copied()))].map(|p|UserState {positions:Positions(p),words:[0;5],balance:Signed(balance)})
}
fn clamp(v:i128)->i64 {v.clamp(i64::MIN as i128,i64::MAX as i128) as i64}
fn reference(balance:i64, pos:&Position, price:i64)->i64 {
    let n=price as i128*pos.size as i128;
    assert!((i64::MIN as i128..=i64::MAX as i128).contains(&n));
    let requirement=n.abs()/pos.leverage.by.get() as i128;
    assert!(requirement<=i64::MAX as i128);
    let total=if pos.leverage.mode==1 {
        let value=clamp(n+pos.leverage.raw_usd as i128);
        if (value as i128)>=requirement {balance}
        else {clamp(clamp(balance as i128+value as i128) as i128-requirement)}
    } else {clamp(clamp(balance as i128+n) as i128-requirement)};
    clamp((-(total as i128)).max(0))
}
#[test]
fn signed_division_and_mode_boundaries() {
    let mut cases=0;
    for mode in [0,1,2,u32::MAX] {
      for leverage in [1,2,3,255,256,u32::MAX] {
       for size in [-9,-1,0,1,9] {
        for isolated in [-100,0,100] {
         for balance in [i64::MIN,i64::MIN+1,-1,0,1,i64::MAX-1,i64::MAX] {
          let p=position(mode,leverage,isolated,size);
          for s in states(balance,&[(10_000,p)]) {
            assert_eq!(s.initial_shortfall(&oracle(11)).0,reference(balance,&p,11)); cases+=1;
          }
         }
        }
       }
      }
    }
    assert_eq!(cases,5040);
}
#[test]
fn isolated_threshold_and_saturation_event_order() {
    // notional -10, requirement 5. Balance 14/15/16 brackets value == requirement.
    for (b,want) in [(14,1),(15,0),(16,0)] {
        for s in states(0,&[(0,position(1,2,b,-1))]) {assert_eq!(s.initial_shortfall(&oracle(10)).0,want);}
    }
    // Saturate the isolated value before comparing it with the requirement.
    for s in states(-1,&[(0,position(1,2,i64::MAX,1))]) {
        EVENTS.set(0); assert_eq!(s.initial_shortfall(&oracle(10)).0,1); assert_eq!(EVENTS.get(),1);
    }
    // Cross addition then subtraction each saturate and emit separately.
    for s in states(i64::MIN,&[(0,position(0,2,0,-1))]) {
        EVENTS.set(0); assert_eq!(s.initial_shortfall(&oracle(10)).0,i64::MAX); assert_eq!(EVENTS.get(),2);
    }
}
#[test]
fn signed_minimum_unsigned_abs_and_wide_division() {
    for lev in [2,3,256,u32::MAX] {
        let p=position(0,lev,0,i64::MIN);
        for s in states(0,&[(0,p)]) {assert_eq!(s.initial_shortfall(&oracle(1)).0,reference(0,&p,1));}
    }
}
#[test]
fn invalid_price_product_requirement_and_oracle_index_reject() {
    // Negative mark; signed product overflow; u64 requirement not representable as i64; bounds.
    for (key,price,size,lev) in [(0,1u64<<63,0,1),(0,2,i64::MAX,1),(0,1,i64::MIN,1),(1,1,1,1)] {
        for s in states(0,&[(key,position(0,lev,0,size))]) {
            assert!(std::panic::catch_unwind(||s.initial_shortfall(&oracle(price))).is_err());
        }
    }
}
#[test]
fn empty_account_extremes_and_wrapped_deque() {
    for b in [i64::MIN,i64::MIN+1,-1,0,1,i64::MAX] {
        for s in states(b,&[]) {assert_eq!(s.initial_shortfall(&oracle(0)).0,clamp((-(b as i128)).max(0)));}
    }
    let p=position(0,2,0,-1);
    let mut d=VecDeque::with_capacity(8);
    for k in 0..8 {d.push_back((k*10_000,p));}
    for _ in 0..5 {d.pop_front();}
    for k in 8..13 {d.push_back((k*10_000,p));}
    assert!(!d.as_slices().1.is_empty());
    let s=UserState {positions:Positions(AssetMap::Flat(d)), words:[0;5],balance:Signed(0)};
    assert_eq!(s.initial_shortfall(&oracle(10)).0,120);
}

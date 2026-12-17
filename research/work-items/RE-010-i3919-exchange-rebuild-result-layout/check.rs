use funding_result_layout::*;
use node115_funding_settlement_user::{settle,Position};
use std::{mem::{size_of, align_of, offset_of}, collections::BTreeMap, num::NonZeroU32};
fn main() {
    assert_eq!((size_of::<Record>(),align_of::<Record>()),(72,8));
    assert_eq!((offset_of!(Record,asset),offset_of!(Record,payment),offset_of!(Record,size),offset_of!(Record,rate),offset_of!(Record,notional),offset_of!(Record,user),offset_of!(Record,time)),(0,8,16,24,32,40,60));
    assert_eq!((size_of::<Timestamp>(),offset_of!(Timestamp,date_word),offset_of!(Timestamp,seconds),offset_of!(Timestamp,nanos)),(12,0,4,8));
    assert_eq!((size_of::<SettlementView>(),align_of::<SettlementView>()),(80,8));
    assert_eq!((offset_of!(SettlementView,capacity),offset_of!(SettlementView,records),offset_of!(SettlementView,length),offset_of!(SettlementView,total_payment),offset_of!(SettlementView,largest_tag),offset_of!(SettlementView,largest_asset),offset_of!(SettlementView,largest_absolute_notional),offset_of!(SettlementView,largest_user)),(0,8,16,24,32,40,48,56));
    assert_eq!((size_of::<AccountSettlementView>(),offset_of!(AccountSettlementView,settlement)),(104,24));
    let time=node115_funding_settlement_user::Timestamp {date_word:NonZeroU32::new(0x1020304).unwrap(),seconds:0x5060708,nanos:0x90a0b0c};
    let user=core::array::from_fn(|i| i as u8 + 1);
    for count in [0,1,2,4,17,128] {
        for rate in [0.0,-0.0,0.125,-0.5,f64::INFINITY,f64::from_bits(0x7ff8000000001234)] {
            let mut positions=(0..count).map(|i|(i,Position{margin_mode:0,isolated_balance:0,size:if i%2==0 {2} else {-3},funding_accumulators:[0;3]})).collect::<BTreeMap<_,_>>();
            let rates=(0..count).map(|i|(i,rate)).collect();
            let mut cross=0;
            let mut out: Settlement=settle(&mut positions,&rates,&vec![10;count as usize],&mut cross,user,Some(time)).unwrap().into();
            out.records.reserve(13);
            let view=out.native_account_view([0x5a;20]);
            assert_eq!(view.user,[0x5a;20]);
            let v=view.settlement;
            assert_eq!((v.capacity,v.records,v.length),(out.records.capacity(),out.records.as_ptr(),out.records.len()));
            assert_eq!(v.total_payment,out.total_payment);
            assert_eq!(v.largest_tag,u64::from(!out.records.is_empty()));
            if let Some(l)=&out.largest {assert_eq!((v.largest_asset,v.largest_absolute_notional,v.largest_user),(l.asset,l.absolute_notional,l.user));}
            // Read initialized fields individually; never inspect native padding.
            for r in &out.records { assert_eq!(r.rate.to_bits(),rate.to_bits()); assert_eq!((r.time.date_word,r.time.seconds,r.time.nanos),(time.date_word,time.seconds,time.nanos)); assert_eq!(r.user,user); }
        }
    }
    let empty=Settlement{records:Vec::new(),total_payment:0,largest:None};
    assert_eq!((empty.native_view().capacity,empty.native_view().length,empty.native_view().largest_tag),(0,0,0));
    assert_eq!(empty.native_view().records as usize,8);
    println!("record=72 result=80 collector=104; 36 settlement cases, empty/reserved vectors, NaN bits and distinct outer address passed");
}

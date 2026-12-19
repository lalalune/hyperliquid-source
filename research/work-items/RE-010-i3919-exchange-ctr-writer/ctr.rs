mod predicate {
    #[inline(never)]
    pub fn empty<T: Default + PartialEq>(x: &T) -> bool {
        *x == T::default()
    }
}
use predicate::empty;

#[derive(serde::Serialize, PartialEq, Default)]
pub struct Count(u64);

#[derive(Serialize)]
pub struct ExchangeCounters {
    #[serde(skip_serializing_if = "omit")]
    tn: Count,
    #[serde(skip_serializing_if = "omit")]
    vn: Count,
    #[serde(skip_serializing_if = "omit")]
    tc: Count,
    #[serde(skip_serializing_if = "omit")]
    sc: Count,
    #[serde(skip_serializing_if = "omit")]
    to: u64,
    #[serde(skip_serializing_if = "omit")]
    so: u64,
    #[serde(skip_serializing_if = "empty")]
    ac: AbstractionCounters,
    #[serde(skip_serializing_if = "omit")]
    ad: u64,
}

const _: () = {
    assert!(std::mem::size_of::<ExchangeCounters>() == 256);
    assert!(std::mem::size_of::<AbstractionCounters>() == 200);
    assert!(std::mem::offset_of!(ExchangeCounters, ac) == 0);
    assert!(std::mem::offset_of!(ExchangeCounters, tn) == 200);
    assert!(std::mem::offset_of!(ExchangeCounters, ad) == 248);
};

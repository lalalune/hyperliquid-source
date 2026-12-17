//! `l1/src/qtys` saturating-with-alert quantity addition (macro-generated in
//! node #115; panic/alert `Location`s `qtys/impl_ntl.rs:682` and
//! `qtys/mod.rs:835`). Shape as in the RE-004 Wave-20 fp-l1 precedent.
use std::ops::Add;

macro_rules! alerting_qty {
    ($name:ident) => {
        #[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Debug)]
        pub struct $name(pub u64);

        impl Add for $name {
            type Output = $name;
            #[inline]
            fn add(self, rhs: $name) -> $name {
                match self.0.checked_add(rhs.0) {
                    Some(v) => $name(v),
                    None => {
                        hl_cl_fees_ext::qty_alert(0);
                        $name(self.0.saturating_add(rhs.0))
                    }
                }
            }
        }
    };
}

alerting_qty!(Ntl);
alerting_qty!(Vlm);

//! Checked quantities (node 115 directory l1/src/qtys). Only the alert macro and the two submodules that
//! node 115 names in this window are modelled; names are provisional.

/// Defines an overflow alert sink; Location::caller() in macro-generated code reports the invocation.
macro_rules! overflow_alert {
    ($name:ident) => {
        #[inline(always)]
        pub fn $name() {
            crate::alert(0, std::panic::Location::caller())
        }
    };
}

pub mod impl_ntl;
pub mod impl_sz;

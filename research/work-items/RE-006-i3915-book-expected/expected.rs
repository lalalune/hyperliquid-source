//! Visitor diagnostics for the book and TWAP readers, following the fmt::Write
//! boundary in node115-first-party-byte-census/src/expecting_wave3.rs.
use std::fmt::{Result, Write};

macro_rules! descriptions {
    ($($id:ident => $message:literal),+ $(,)?) => {
        $(
            #[unsafe(no_mangle)]
            pub fn $id(_: &(), out: &mut &mut dyn Write) -> Result {
                out.write_str($message)
            }
        )+

        #[test]
        fn descriptions_and_errors() {
            struct Refuse;
            impl Write for Refuse {
                fn write_str(&mut self, _: &str) -> Result { Err(std::fmt::Error) }
            }
            $(
                let mut buf = String::from("expected ");
                $id(&(), &mut (&mut buf as &mut dyn Write)).unwrap();
                assert_eq!(buf, concat!("expected ", $message));
                assert!($id(&(), &mut (&mut Refuse as &mut dyn Write)).is_err());
            )+
        }
    }
}
descriptions! {
    book => "struct Book",
    half => "struct Half",
    slab => "struct Slab",
    entry => "enum Entry",
    orders => "tuple struct BookOrders",
    untriggered => "enum UntriggeredOrder",
    trigger => "struct Trigger",
    triggered => "struct TriggerOrder",
    trailing => "struct TrailingStopOrder",
    waiting => "struct WaitingTwap",
    schedule => "struct TwapSchedule",
    tracker => "struct TwapTracker",
    gated => "struct TwapTrigger",
}

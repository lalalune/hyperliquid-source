//! What the functions need of the exchange state. The node has two state layouts; only the place of the clearinghouses differs here.
use crate::tracker::SpotMeta;
use events::Time;
use lookup::Clearinghouses;

pub trait State {
    fn time(&self) -> &Time;
    fn spot_meta(&self) -> &SpotMeta;
    fn clearinghouses(&self) -> &Clearinghouses;
}
macro_rules! state {
    ($name:ident, $clearinghouses:expr) => {
        #[repr(C)]
        pub struct $name { _p0: [u8; 0x60], time: Time, _p1: [u8; 0x24], spot_meta: SpotMeta, _p2: [u8; $clearinghouses - 0xd0], clearinghouses: Clearinghouses }
        impl State for $name {
            fn time(&self) -> &Time { &self.time }
            fn spot_meta(&self) -> &SpotMeta { &self.spot_meta }
            fn clearinghouses(&self) -> &Clearinghouses { &self.clearinghouses }
        }
        const _: [(); 0x60] = [(); std::mem::offset_of!($name, time)];
        const _: [(); 0x90] = [(); std::mem::offset_of!($name, spot_meta)];
        const _: [(); $clearinghouses] = [(); std::mem::offset_of!($name, clearinghouses)];
    };
}
state!(LongState, 0x1330);
state!(ShortState, 0x7c0);

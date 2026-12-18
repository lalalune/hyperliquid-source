use serde::Serialize;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    arms::retain();
    black_box(std::io::Write::write_all as fn(&mut Vec<u8>, &[u8]) -> std::io::Result<()>);
    black_box(arms::write as fn(&arms::CancelAction, &mut _) -> _);
    black_box(Vec::<u64>::reserve as fn(&mut Vec<u64>, usize));
}
mod arms {
    use super::*;
    use node115_alt_trading_action_serialize::types::Cancel;
    type Compact<'a> = serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::CompactFormatter>;
    #[allow(dead_code)]
    struct Tagged<'a, 'b> {
        ty: &'static str,
        variant: &'static str,
        key: &'static str,
        value: &'static str,
        delegate: &'a mut Compact<'b>,
    }
    impl<'a, 'b> Tagged<'a, 'b> {
        #[inline(never)]
        fn serialize_struct(
            self,
            name: &'static str,
            len: usize,
        ) -> serde_json::Result<
            serde_json::ser::Compound<'a, &'b mut Vec<u8>, serde_json::ser::CompactFormatter>,
        > {
            use serde::{ser::SerializeStruct, Serializer};
            let mut m = self.delegate.serialize_struct(name, len + 1)?;
            m.serialize_field(self.key, self.value)?;
            Ok(m)
        }
    }
    #[inline(never)]
    fn records(s: &mut Compact, orders: &Vec<Cancel>) -> serde_json::Result<()> {
        orders.serialize(s)
    }
    pub fn retain() {
        black_box(records as fn(&mut Compact, &Vec<Cancel>) -> _);
        type M<'a, 'b> =
            serde_json::ser::Compound<'a, &'b mut Vec<u8>, serde_json::ser::CompactFormatter>;

        black_box(M::entry::<Flag> as fn(_, _, _) -> _);

        black_box(Tagged::serialize_struct as fn(_, _, _) -> _);
    }

    pub struct Flag(u8);
    impl Serialize for Flag {
        #[inline(always)]
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_bool(self.0 != 0)
        }
    }
    pub struct CancelAction {
        pub cancels: Vec<Cancel>,
        pub f: Flag,
    }
    pub fn write(a: &CancelAction, w: &mut Compact) -> serde_json::Result<()> {
        a.serialize(Tagged {
            ty: "Action",
            variant: "Cancel",
            key: "type",
            value: "cancel",
            delegate: w,
        })
    }
    impl CancelAction {
        #[inline(never)]
        fn serialize(&self, s: Tagged) -> serde_json::Result<()> {
            use serde::ser::SerializeStruct;
            let mut m = s.serialize_struct("CancelAction", if self.f.0 != 0 { 2 } else { 1 })?;
            #[cfg(direct)]
            m.field_with("cancels", |s| self.cancels.serialize(s).map(|()| false))?;
            #[cfg(not(direct))]
            m.field_with("cancels", |s| records(s, &self.cancels).map(|()| false))?;
            if self.f.0 != 0 {
                m.entry("f", &self.f)?;
            }
            m.end()
        }
    }
}

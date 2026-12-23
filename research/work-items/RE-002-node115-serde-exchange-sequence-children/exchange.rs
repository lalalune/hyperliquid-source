use rmp_serde::decode::Error;
use serde::de::{value::SeqDeserializer, Deserialize, SeqAccess};
use state::{bridge::Bridge2, exchange::Exchange, misc::ExchangeMisc};
use std::{hint::black_box, iter::Copied, marker::PhantomData, slice::Iter};

#[global_allocator]
static GLOBAL: jem_abi::Jemalloc = jem_abi::Jemalloc;
type Bytes<'de> = SeqDeserializer<Copied<Iter<'de, u8>>, Error>;
#[inline(never)]
fn next<'de, T: Deserialize<'de>>(source: &mut Bytes<'de>) -> Result<Option<T>, Error> {
    black_box(<Bytes<'de> as SeqAccess<'de>>::next_element_seed::<PhantomData<T>>)(
        source,
        PhantomData,
    )
}
#[unsafe(no_mangle)]
pub fn exercise() {
    let mut a = Bytes::new(black_box(&[0u8, 1, 2][..]).iter().copied());
    let _ = black_box(next::<Bridge2>(&mut a));
    let _ = black_box(next::<ExchangeMisc>(&mut a));
    #[cfg(not(direct))]
    let _ = black_box(Exchange::deserialize(Expose(&mut a)));
    #[cfg(direct)]
    let _ = black_box(read_exchange(&mut a));
}
struct Expose<'de, 'b>(&'b mut Bytes<'de>);
impl<'de, 'b> serde::Deserializer<'de> for Expose<'de, 'b> {
    type Error = Error;
    fn deserialize_any<V: serde::de::Visitor<'de>>(self, v: V) -> Result<V::Value, Error> {
        #[cfg(not(direct))]
        {
            let f: fn(V, &'b mut Bytes<'de>) -> Result<V::Value, Error> = V::visit_seq;
            black_box(f)(v, self.0)
        }
        #[cfg(direct)]
        {
            v.visit_seq(self.0)
        }
    }
    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf option unit unit_struct newtype_struct seq tuple
        tuple_struct map struct enum identifier ignored_any
    }
}

#[cfg(direct)]
#[inline(never)]
fn read_exchange<'de>(a: &mut Bytes<'de>) -> Result<Exchange, Error> {
    Exchange::deserialize(Expose(a))
}

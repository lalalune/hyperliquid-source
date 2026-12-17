// Clean-room model of node #115 function 0x22ebdc0, called by the state save path 0x26a2810.
// Names are local. The ELF fixes the single named field "exchange", that the field is a reference
// (the native body loads the pointer before the field call), the rmp-serde 1.3 runtime struct-map
// switch at serializer offset 0xb, and direct calls to rmp 0.8.14 write_map_len, write_array_len and write_str.
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use serde::Serialize;

/// Opaque stand-in for the native exchange state; its serializer is 0x2c6bee0 and is not claimed.
pub struct Exchange(pub Vec<u64>);

impl Serialize for Exchange {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(s)
    }
}

#[derive(Serialize)]
pub struct AbciStateRef<'a> {
    pub exchange: &'a Exchange
}

pub fn save(e: &Exchange) -> Vec<u8> {
    rmp_serde::to_vec_named(&AbciStateRef { exchange: e }).unwrap()
}

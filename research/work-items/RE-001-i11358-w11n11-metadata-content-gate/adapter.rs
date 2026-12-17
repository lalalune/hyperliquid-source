// SPDX-License-Identifier: MIT
// Independent semantic reconstruction of #115 VA 0x57c3920 normal returns.
// Deserializer, error allocator and destructors remain injected boundaries.
#[derive(Clone)]
pub struct Decoded(pub [u8; 184]);
impl Decoded {
    fn word(&self, at: usize) -> u64 {
        u64::from_le_bytes(self.0[at..at + 8].try_into().unwrap())
    }
}
#[derive(Debug, PartialEq, Eq)]
pub struct IndexedMetadata {
    pub index: u64,
    pub content: [u8; 40],
}
pub trait Helpers {
    fn deserialize(&mut self, name: &str, fields: &[&str]) -> Decoded;
    fn invalid_content(&mut self, message: &str) -> u64;
    fn drop_nested(&mut self, object: &[u8]);
    fn release(&mut self, pointer: u64, size: u64, alignment_argument: u32);
}
pub fn deserialize_metadata(h: &mut impl Helpers) -> Result<IndexedMetadata, u64> {
    let value = h.deserialize("IndexedArtifactSerde", &["hyperliquid_index", "c"]);
    let tag = value.word(0);
    if tag == 7 { return Err(value.word(8)); }
    if tag == 2 {
        return Ok(IndexedMetadata {
            index: value.word(176),
            content: value.0[8..48].try_into().unwrap(),
        });
    }
    let error = h.invalid_content("invalid content");
    // The captured instruction compares only R14D on this rejected branch.
    if tag as u32 == 5 {
        let capacity = value.word(24);
        if capacity == 1u64 << 63 {
            h.drop_nested(&value.0[32..]);
        } else if capacity != 0 {
            h.release(value.word(32), capacity.wrapping_mul(40), 0);
        }
    }
    Err(error)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[derive(Debug, PartialEq, Eq)]
    enum Event { Decode, Invalid, Nested, Free(u64,u64,u32) }
    struct Mock { value: Decoded, events: Vec<Event> }
    impl Helpers for Mock {
        fn deserialize(&mut self, name: &str, fields: &[&str]) -> Decoded {
            assert_eq!(name, "IndexedArtifactSerde");
            assert_eq!(fields, ["hyperliquid_index", "c"]);
            self.events.push(Event::Decode); self.value.clone()
        }
        fn invalid_content(&mut self, message: &str) -> u64 {
            assert_eq!(message,"invalid content"); self.events.push(Event::Invalid); 0xe11
        }
        fn drop_nested(&mut self, object: &[u8]) {
            assert_eq!(object, &self.value.0[32..]); self.events.push(Event::Nested);
        }
        fn release(&mut self, p:u64, n:u64, a:u32) {self.events.push(Event::Free(p,n,a));}
    }
    fn put(value: &mut Decoded, offset: usize, word:u64) {
        value.0[offset..offset+8].copy_from_slice(&word.to_le_bytes());
    }
    fn mock(tag:u64) -> Mock {
        let mut value=Decoded([0xa5;184]); put(&mut value,0,tag);
        Mock {value, events:vec![]}
    }
    #[test] fn success_layout_all_payload_bytes() {
        for index in [0,1,u32::MAX as u64,1<<32,1<<63,u64::MAX] {
            let mut m=mock(2); put(&mut m.value,176,index);
            let mut expected=[0;40];
            for (i,b) in expected.iter_mut().enumerate(){*b=(i*7+3) as u8;}
            m.value.0[8..48].copy_from_slice(&expected);
            assert_eq!(deserialize_metadata(&mut m),Ok(IndexedMetadata{index,content:expected}));
            assert_eq!(m.events,vec![Event::Decode]);
        }
    }
    #[test] fn every_payload_bit_preserved_and_index_independent() {
        for bit in 0..320 {
            let mut m=mock(2); m.value.0[8..48].fill(0);
            m.value.0[8+bit/8]=1<<(bit%8); put(&mut m.value,176,0xfedcba9876543210);
            let result=deserialize_metadata(&mut m).unwrap();
            assert_eq!(result.index,0xfedcba9876543210);
            let mut expected=[0;40]; expected[bit/8]=1<<(bit%8);
            assert_eq!(result.content,expected);
        }
    }
    #[test] fn decoder_error_unchanged_without_cleanup() {
        for error in [0,1,1<<32,1<<63,u64::MAX] {
            let mut m=mock(7); put(&mut m.value,8,error); put(&mut m.value,24,1);
            assert_eq!(deserialize_metadata(&mut m),Err(error));
            assert_eq!(m.events,vec![Event::Decode]);
        }
    }
    #[test] fn wrong_content_tags_are_not_success() {
        for tag in [0,1,3,4,6,8,0x100000002,0x100000007,u64::MAX] {
            let mut m=mock(tag);
            assert_eq!(deserialize_metadata(&mut m),Err(0xe11));
            assert_eq!(m.events,vec![Event::Decode,Event::Invalid]);
        }
    }
    #[test] fn rejected_artifact_cleanup_order_and_boundaries() {
        // Last two rows pin machine arithmetic only; not reachable capacities.
        for (capacity,size) in [(0,None),(1,Some(40)),(2,Some(80)),
            (0x7fffffffffffffff,Some(0xffffffffffffffd8)),
            (u64::MAX,Some(0xffffffffffffffd8))] {
            let mut m=mock(5); put(&mut m.value,24,capacity); put(&mut m.value,32,0x12345678);
            assert_eq!(deserialize_metadata(&mut m),Err(0xe11));
            let mut expected=vec![Event::Decode,Event::Invalid];
            if let Some(n)=size {expected.push(Event::Free(0x12345678,n,0));}
            assert_eq!(m.events,expected);
        }
    }
    #[test] fn nested_niche_is_not_a_capacity() {
        let mut m=mock(5); put(&mut m.value,24,1<<63);
        assert_eq!(deserialize_metadata(&mut m),Err(0xe11));
        assert_eq!(m.events,vec![Event::Decode,Event::Invalid,Event::Nested]);
    }
    #[test] fn cleanup_compare_is_low_dword() {
        let mut m=mock(0xffffffff00000005); put(&mut m.value,24,2); put(&mut m.value,32,9);
        assert_eq!(deserialize_metadata(&mut m),Err(0xe11));
        assert_eq!(m.events,vec![Event::Decode,Event::Invalid,Event::Free(9,80,0)]);
    }
    #[test] fn irrelevant_success_storage_does_not_leak() {
        let mut m=mock(2); m.value.0[8..48].fill(42); put(&mut m.value,176,17);
        let expected=deserialize_metadata(&mut m).unwrap();
        for byte in 48..176 {m.value.0[byte]^=0xff;}
        assert_eq!(deserialize_metadata(&mut m).unwrap(),expected);
    }
}

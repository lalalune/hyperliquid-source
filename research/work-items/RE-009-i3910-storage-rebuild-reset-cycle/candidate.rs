// Independently authored MIT recovery; Rust allocation/layout are not C++ ABI.
#[derive(Debug)]
pub struct Builder {
    pub interval: i32,
    pub share_keys: u8,
    pub delta_values: u8,
    pub bytes: Vec<u8>,
    pub restarts: Vec<u32>,
    pub estimate: u64,
    pub counter: i32,
    pub finished: u8,
    pub last_key: Vec<u8>,
    pub increment: f64,
    pub accumulator: f64,
    pub enabled: u8,
    pub hashes: Vec<u64>,
}
impl Builder {
    #[no_mangle]
    #[inline(never)]
    pub fn reset(&mut self) {
        self.bytes.clear();
        self.restarts.resize(1, 0);
        self.estimate = 8;
        self.counter = 0;
        self.finished = 0;
        self.last_key.clear();
        if self.enabled != 0 && self.increment > 0.0 {
            self.reset_annex();
        }
    }
    #[no_mangle]
    #[inline(never)]
    pub fn reset_annex(&mut self) {
        self.accumulator = 0.0;
        self.enabled = 1;
        self.hashes.clear();
    }
    #[no_mangle]
    #[inline(never)]
    pub fn swap_and_reset(&mut self, destination: &mut Vec<u8>) {
        std::mem::swap(&mut self.bytes, destination);
        self.reset();
    }
}
#[no_mangle]
pub fn recovered_reset(b: &mut Builder) { b.reset() }
#[no_mangle]
pub fn recovered_swap(b: &mut Builder, destination: &mut Vec<u8>) { b.swap_and_reset(destination) }

#[cfg(test)]
mod tests {
    use super::*;
    fn state(restarts: Vec<u32>, enabled: u8, increment: f64) -> Builder {
        Builder { interval: -17, share_keys: 7, delta_values: 255,
            bytes: vec![0, 255, 0, 128], restarts, estimate: u64::MAX,
            counter: i32::MIN, finished: 255, last_key: vec![255,0,1],
            increment, accumulator: f64::from_bits(0x7ff8000000000042),
            enabled, hashes: vec![0, u64::MAX, 42] }
    }
    #[test]
    fn reset_matrix() {
        let increments = [f64::NEG_INFINITY, -1.0, -f64::MIN_POSITIVE,
            -0.0, 0.0, f64::from_bits(1), f64::MIN_POSITIVE, 1.0,
            f64::INFINITY, f64::from_bits(0x7ff8000000000042),
            f64::from_bits(0xfff8000000000042)];
        let mut count = 0;
        for (inc_index, increment) in increments.into_iter().enumerate() {
            // Explicit truth table: positive subnormal through +infinity only.
            let positive = (5..=8).contains(&inc_index);
            for enabled in [0,1,2,127,255] {
                for restarts in [vec![], vec![0], vec![u32::MAX], vec![19,0,42]] {
                    let first = restarts.first().copied().unwrap_or(0);
                    let mut b = state(restarts, enabled, increment);
                    let bytes_cap=b.bytes.capacity(); let keys_cap=b.last_key.capacity();
                    let hash_cap=b.hashes.capacity(); let restart_cap=b.restarts.capacity();
                    for _ in 0..2 {
                        b.reset();
                        assert!(b.bytes.is_empty() && b.last_key.is_empty());
                        assert_eq!(b.restarts, [first]);
                        assert_eq!((b.estimate,b.counter,b.finished),(8,0,0));
                        assert_eq!((b.interval,b.share_keys,b.delta_values),(-17,7,255));
                        assert_eq!(b.increment.to_bits(),increment.to_bits());
                        if enabled != 0 && positive {
                            assert_eq!(b.accumulator.to_bits(),0);
                            assert_eq!(b.enabled,1); assert!(b.hashes.is_empty());
                        } else {
                            assert_eq!(b.accumulator.to_bits(),0x7ff8000000000042);
                            assert_eq!(b.enabled,enabled); assert_eq!(b.hashes,[0,u64::MAX,42]);
                        }
                        assert_eq!(b.bytes.capacity(),bytes_cap);
                        assert_eq!(b.last_key.capacity(),keys_cap);
                        assert_eq!(b.hashes.capacity(),hash_cap);
                        assert!(b.restarts.capacity()>=restart_cap);
                    }
                    count+=1;
                }
            }
        }
        assert_eq!(count,220);
    }
    #[test]
    fn swap_preserves_output_and_reuses_destination_allocation() {
        for n in [0,1,7,128,4096] {
            let mut b=state(vec![0,19],1,1.0);
            let original=b.bytes.clone();
            let mut out=vec![91;n]; out.reserve(5000);
            let pointer=out.as_ptr(); let capacity=out.capacity();
            b.swap_and_reset(&mut out);
            assert_eq!(out,original); assert!(b.bytes.is_empty());
            assert_eq!(b.bytes.as_ptr(),pointer); assert_eq!(b.bytes.capacity(),capacity);
            assert_eq!(b.restarts,[0]);
            b.bytes.extend_from_slice(b"next"); b.counter=1; b.finished=1;
            b.swap_and_reset(&mut out);
            assert_eq!(out,b"next"); assert_eq!((b.counter,b.finished),(0,0));
        }
    }
    #[test]
    fn direct_annex_is_unconditional() {
        let mut b=state(vec![],0,f64::NAN);
        b.reset_annex();
        assert_eq!(b.enabled,1); assert_eq!(b.accumulator.to_bits(),0);
        assert!(b.hashes.is_empty()); assert!(b.increment.is_nan());
        assert_eq!(b.bytes,[0,255,0,128]);
    }
}

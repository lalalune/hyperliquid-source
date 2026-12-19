#[no_mangle]
pub fn first(v: &mut Vec<[u128; 21]>, x: [u128; 21]) {
    v.push(x)
}
#[no_mangle]
pub fn second(v: &mut Vec<[u64; 162]>, x: [u64; 162]) {
    v.push(x)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn floors_and_first_doubling() {
        let mut small = Vec::new();
        let mut large = Vec::new();
        for i in 0..5 {
            first(&mut small, [i; 21]);
            second(&mut large, [i as u64; 162]);
            assert_eq!(small.capacity(), [4, 4, 4, 4, 8][i as usize]);
            assert_eq!(large.capacity(), [1, 2, 4, 4, 8][i as usize]);
            assert_eq!(small[i as usize][20], i);
            assert_eq!(large[i as usize][161], i as u64);
        }
    }
}

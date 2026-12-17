//! Independent deterministic semantic fixtures; only authored Rust executes.
use bridge_tail::{append_dynamic_bytes, dynamic_length_word};
fn main() {
    for length in 0usize..=257 {
        for prefix_len in 0usize..=3 {
            for spare in [0, 1, 2, 16] {
                let input: Vec<u8> = (0..length).map(|i| ((i * 73 + length * 19) % 256) as u8).collect();
                let original = input.clone();
                let mut words = Vec::with_capacity(prefix_len + spare);
                for i in 0..prefix_len { words.push([0x90 + i as u8;32]); }
                let old = words.clone();
                append_dynamic_bytes(&mut words, &input);
                assert_eq!(input, original);
                assert_eq!(&words[..prefix_len], &old);
                assert_eq!(words.len(), prefix_len + 1 + length.div_ceil(32));
                print!("case {length} {prefix_len} {spare} ");
                for word in &words { for b in word { print!("{b:02x}"); } }
                println!();
                // A second append must preserve both the prefix and first tail.
                let first = words.clone();
                append_dynamic_bytes(&mut words, &[0xfe,0x80,0x01]);
                assert_eq!(&words[..first.len()], &first);
                assert_eq!(words.len(), first.len()+2);
                assert_eq!(&words[first.len()+1][..3], &[0xfe,0x80,0x01]);
                assert_eq!(&words[first.len()+1][3..], &[0;29]);
            }
        }
    }
    for n in [0,1,31,32,33,u32::MAX as usize,1usize<<32,(1usize<<32)+1,usize::MAX] {
        print!("length {n} ");
        for b in dynamic_length_word(n) { print!("{b:02x}"); }
        println!();
    }
    for seed in 0u64..256 {
        let address0 = core::array::from_fn::<_, 20, _>(|i| (seed as u8).wrapping_add(i as u8));
        let address1 = core::array::from_fn::<_, 20, _>(|i| (seed as u8).wrapping_sub(i as u8));
        let scalar0 = seed.wrapping_mul(0x0101_0101_0101_0101);
        let scalar1 = !scalar0;
        let expected = node115_bridge_request_abi::encode_request_withdrawal(&address0, &address1, scalar0, scalar1);
        let mut head = vec![[0u8;32];5];
        head[0][31] = 160;
        head[1][12..].copy_from_slice(&address0);
        head[2][12..].copy_from_slice(&address1);
        head[3][24..].copy_from_slice(&scalar0.to_be_bytes());
        head[4][24..].copy_from_slice(&scalar1.to_be_bytes());
        append_dynamic_bytes(&mut head, b"requestWithdrawal");
        let actual = node115_bridge_word_flatten::collect_remaining(head.into_iter().flatten());
        assert_eq!(actual, expected);
        print!("withdrawal {seed} ");
        for b in actual { print!("{b:02x}"); }
        println!();
    }

}

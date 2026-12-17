use node115_nested_certificate_decision::{digest::serialize_message, signer::VoteFrame};

#[test]
fn variant_one_reserves_the_native_size() {
    for (words, size) in [
        ([250; 5], 58),
        ([251; 5], 68),
        ([65535; 5], 68),
        ([65536; 5], 78),
        ([u32::MAX as u64; 5], 78),
        ([1 << 32; 5], 98),
        ([u64::MAX; 5], 98),
        ([250, 251, 65536, 1 << 32, 0], 72),
    ] {
        let message = serialize_message(&VoteFrame {
            hash: [0; 32],
            signer: [0; 20],
            pair: [words[0], words[1]],
            f30: words[2],
            f38: words[3],
            f40: words[4],
        });
        assert_eq!((message.len(), message.capacity()), (size, size));
    }
}

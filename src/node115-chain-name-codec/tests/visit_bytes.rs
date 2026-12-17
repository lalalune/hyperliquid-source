use node115_chain_name_codec::{ChainName, JsonChain, TaggedChain};

#[test]
fn byte_visitors_share_exact_success_tags() {
    for name in ChainName::ALL {
        let bytes = name.name().as_bytes();
        assert_eq!(TaggedChain::from(bytes), TaggedChain::Name(name));
        assert_eq!(JsonChain::from(bytes), JsonChain::Name(name));
    }
}

#[test]
fn rejected_bytes_are_lossy_only_in_the_diagnostic() {
    for (input, spelling) in [
        (&b"Local\x00"[..], "Local\0"),
        (b"\xffSandbox", "�Sandbox"),
        (b"Testnet\xe2\x82", "Testnet�"),
        (b"Main\xf0(\x8c(net", "Main�(�(net"),
        (b"\xc3\xa9", "é"),
        (b"", ""),
    ] {
        let bytes = input.to_vec();
        let tagged = TaggedChain::from(bytes.as_slice());
        let json = JsonChain::from(bytes.as_slice());
        drop(bytes);
        let expected = format!(
            "unknown variant `{spelling}`, expected one of `Local`, `Sandbox`, `Testnet`, `Mainnet`"
        );
        let JsonChain::Error(error) = json else {
            panic!("accepted {input:?}")
        };
        assert_eq!((error.code, error.line, error.column), (0, 0, 0));
        assert_eq!(&*error.message, expected);
        assert_eq!(tagged, TaggedChain::Message(expected));
    }
}

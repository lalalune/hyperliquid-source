use node115_chain_name_codec::{ChainName, TaggedChain};

#[test]
fn tagged_visitor_owns_the_rejected_spelling() {
    assert_eq!(
        TaggedChain::from("Mainnet"),
        TaggedChain::Name(ChainName::Mainnet)
    );
    let result = TaggedChain::from(String::from("MainNet").as_str());
    assert_eq!(
        result,
        TaggedChain::Message(
            "unknown variant `MainNet`, expected one of `Local`, `Sandbox`, `Testnet`, `Mainnet`"
                .into()
        )
    );
}

#[test]
fn json_location_inside_the_name_is_preserved_as_text() {
    use node115_chain_name_codec::JsonChain;
    assert_eq!(JsonChain::from("Local"), JsonChain::Name(ChainName::Local));
    let JsonChain::Error(error) = JsonChain::from("Local at line 42 column 7") else {
        panic!("unexpected name");
    };
    assert_eq!((error.code, error.line, error.column), (0, 0, 0));
    assert_eq!(&*error.message,
        "unknown variant `Local at line 42 column 7`, expected one of `Local`, `Sandbox`, `Testnet`, `Mainnet`");
}

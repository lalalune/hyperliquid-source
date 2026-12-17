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

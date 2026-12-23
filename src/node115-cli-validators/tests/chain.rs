use node115_cli_validators::validate_chain;

#[test]
fn chain_requires_the_entire_case_sensitive_name() {
    for word in ["Local", "Sandbox", "Testnet", "Mainnet"] {
        assert_eq!(validate_chain(word.as_bytes()), Ok(()));
        for invalid in [
            word.to_lowercase(),
            word[..word.len() - 1].to_owned(),
            format!("{word}\0"),
            format!(" {word}"),
        ] {
            assert_eq!(
                validate_chain(invalid.as_bytes()),
                Err("Matching variant not found"),
                "{invalid:?}"
            );
        }
    }
}

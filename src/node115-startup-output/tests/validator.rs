use node115_startup_output::ReplicaStyleValidator;

#[test]
fn callback_checks_every_byte_and_returns_the_owned_diagnostic() {
    let validator = ReplicaStyleValidator;
    let reject = |value: String| {
        assert_eq!(
            validator.validate(value).unwrap_err(),
            "Matching variant not found"
        );
    };
    reject(String::new());
    reject(String::with_capacity(64));
    reject("actións".into());
    for word in ["actions", "recent-actions", "actions-and-responses"] {
        assert_eq!(validator.validate(word.into()), Ok(()));
        reject(word[..word.len() - 1].into());
        reject(format!("{word}\0"));
        for i in 0..word.len() {
            let mut changed = word.to_owned();
            changed.replace_range(i..=i, "_");
            reject(changed);
        }
    }
}

use node115_db::rocks_db::current::{CurrentError, current_manifest};

#[test]
fn matches_the_pinned_version_set_on_every_reference_input() {
    let oracle = include_str!(
        "../../../research/work-items/RE-009-current-manifest-pointer-115/expected.txt"
    );
    for row in oracle.lines() {
        let mut fields = row.split_whitespace();
        let input = fields.next().unwrap().strip_prefix("current=").unwrap();
        let contents = (0..input.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&input[i..i + 2], 16).unwrap())
            .collect::<Vec<_>>();
        let result = current_manifest(&contents);
        match fields.next().unwrap() {
            "corruption" => assert!(result.is_err(), "{row}"),
            number => {
                let manifest = result.unwrap();
                assert_eq!(
                    manifest.number.to_string(),
                    number.strip_prefix("manifest=").unwrap()
                );
                let suffix = fields.next().unwrap().strip_prefix("suffix=").unwrap();
                assert_eq!(manifest.basename, suffix.trim_start_matches('/'));
            }
        }
    }
}

#[test]
fn preserves_newline_and_descriptor_error_classes() {
    assert_eq!(current_manifest(b""), Err(CurrentError::MissingNewline));
    for bytes in [
        b"MANIFEST-+1\n".as_slice(),
        b"MANIFEST-\xff\n",
        b"//MANIFEST-1\n",
        b"MANIFEST-1/2\n",
    ] {
        assert_eq!(
            current_manifest(bytes),
            Err(CurrentError::InvalidDescriptor)
        );
    }
}

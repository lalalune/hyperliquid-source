use node115_checkpoint_clock_text::{parse_checkpoint_clock, stage_decoded_clock_pair};

#[test]
fn variable_width_and_trim_items_produce_the_same_staged_words() {
    let canonical = "2024-02-09T03:04:05.12";
    let mut expected = vec![0; 0x27a8];
    stage_decoded_clock_pair(&mut expected, 0, canonical, canonical).unwrap();
    for text in [
        "2024-2-9T3:4:5.12",
        "2024-02-9T03:4:05.12",
        " 2024 \t- 2 -\u{2003}9 T 3 : 4 : 5.12\n",
    ] {
        let mut actual = vec![0; 0x27a8];
        stage_decoded_clock_pair(&mut actual, 0, text, canonical).unwrap();
        assert_eq!(actual, expected, "{text:?}");
    }
}

#[test]
fn separators_and_the_fraction_have_distinct_boundaries() {
    for text in [
        "2024-002-9T3:4:5",
        "2024-2-009T3:4:5",
        "2024-2-9T003:4:5",
        "2024-2-9T3:004:5",
        "2024-2-9T3:4:005",
        "2024-2-9t3:4:5",
        "2024-2-9T3:4:5 .1",
        "2024-2-9T3:4:5. 1",
        "2024-2-9T3::5",
        "2024-2-9T3:4:５",
        "2024-2-9T3:4:5\u{200b}",
    ] {
        assert!(parse_checkpoint_clock(text).is_none(), "{text}");
    }
}

#![cfg(feature = "tuple")]

use node115_nonce_key_decode::sequence::{
    pending::main_map::read_agent_tracker, tracker::ignore_value,
};

#[test]
fn tracker_unknowns_at_all_three_sites() {
    let key = "ab".repeat(20);
    let input = format!(
        r#"{{"x":[{{"\uD800":"\uDC00"}},false,null],"user_to_main_agent":[["{key}",{{"a":"{key}","x":-0.25E+999999}}]],"user_to_extra_agents":[["{key}",[{{"x":true,"a":"{key}"}}]]],"x":{{}},"agent_to_user":[]}}tail"#
    );
    let parse = |s: &str| read_agent_tracker(s.as_bytes(), 0, 6, &mut Vec::new(), ignore_value);
    let (tracker, n) = parse(&input).unwrap();
    assert_eq!(&input[n..], "tail");
    assert_eq!(
        tracker.user_to_extra_agents[0].1[0].agent.address,
        [0xab; 20]
    );
    for (from, to) in [
        ("DC00", "DC0G"),
        ("-0.25", "-01.25"),
        ("true", "truE"),
        ("null]", "null,]"),
        ("false", "false0"),
    ] {
        assert!(parse(&input.replace(from, to)).is_err(), "{to}");
    }
}

#[test]
fn ignored_prefix_boundaries() {
    let deep = format!("{}0{}", "[".repeat(512), "]".repeat(512));
    for value in [
        deep.as_str(),
        " \t\n\r-123.0e-42",
        r#"{"x" : [ ], "x":[true,{},{"a":null}]}"#,
        r#""\uD800""#,
        "18446744073709551616",
    ] {
        let input = format!("{value} ,");
        assert_eq!(ignore_value(input.as_bytes(), 0, 1), Some(value.len()));
    }
    for bad in [
        "",
        "-",
        "01",
        "1.",
        "1e",
        "-2E+",
        "[}",
        "[,1]",
        "[0 1]",
        "{1:2}",
        r#"{"x":1,}"#,
        r#"{"x"1}"#,
        "\"\n\"",
        r#""\uabc""#,
        r#""\x""#,
    ] {
        assert_eq!(ignore_value(bad.as_bytes(), 1, 0), None, "{bad}");
    }
}

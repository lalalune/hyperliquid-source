use node115_abci::state::diagnostic::write_link_warning;

#[test]
fn link_warning_uses_debug_fields_and_a_literal_message() {
    let mut out = String::new();
    write_link_warning(
        &mut out,
        "T",
        "N",
        "one\ntwo",
        &"a\"".into(),
        &"b".into(),
        u64::MAX,
    )
    .unwrap();
    assert_eq!(out, "T WARN >>> N @@ linked abci state @@ [desc: \"one\\ntwo\"] @ [periodic_fln: \"a\\\"\"] @ [fln: \"b\"] @ [height: 18446744073709551615]\n\n");
}

#[test]
fn fields_truncate_independently_on_utf8_boundaries() {
    let mut out = String::new();
    let prefix = "x".repeat(9998);
    write_link_warning(
        &mut out,
        "",
        "",
        &format!("{prefix}é"),
        &prefix,
        &"next".into(),
        0,
    )
    .unwrap();
    assert_eq!(out, format!(" WARN >>>  @@ linked abci state @@ [desc: \"{prefix}[...]] @ [periodic_fln: \"{prefix}\"[...]] @ [fln: \"next\"] @ [height: 0]\n\n"));
}

use node115_db::rocks_db::persisted_layout::{LayoutError, read_family_layouts};
const HEX: &str =
    include_str!("../../../research/work-items/RE-009-checkpoint-options-layout-115/OPTIONS.hex");
const EXPECTED: &str =
    include_str!("../../../research/work-items/RE-009-checkpoint-options-layout-115/expected.txt");
fn input() -> String {
    let file =
        std::env::var_os("HL_OPTIONS_CAPTURE").map(|path| std::fs::read_to_string(path).unwrap());
    let mut bytes = Vec::new();
    for line in file.as_deref().unwrap_or(HEX).lines() {
        for i in (0..line.len()).step_by(2) {
            bytes.push(u8::from_str_radix(&line[i..i + 2], 16).unwrap());
        }
    }
    String::from_utf8(bytes).unwrap()
}
#[test]
fn compare_with_reference_loader() {
    let layouts = read_family_layouts(&input()).unwrap();
    let actual: String = layouts
        .into_iter()
        .map(|(name, x)| {
            format!(
                "{name} {} {} {} {}\n",
                x.write_buffer_size, x.block_size, x.block_restart_interval, x.format_version
            )
        })
        .collect();
    assert_eq!(actual, EXPECTED);
}
#[test]
fn rejects_unbound_tables_missing_values_and_unknown_versions() {
    let text = input();
    let altered = text.replace(
        r#"TableOptions/BlockBasedTable "default""#,
        r#"TableOptions/BlockBasedTable "other""#,
    );
    assert!(matches!(
        read_family_layouts(&altered),
        Err(LayoutError::UnknownFamily(_))
    ));
    assert_eq!(
        read_family_layouts(&text.replace("block_size=4096", "omitted=4096")),
        Err(LayoutError::Missing("block_size"))
    );
    assert_eq!(
        read_family_layouts(&text.replace("options_file_version=1.1", "options_file_version=8.0")),
        Err(LayoutError::InvalidValue("options_file_version"))
    );
}

#[test]
fn checks_persisted_layout_ranges() {
    let text = input();
    for (original, replacement, field) in [
        (
            "write_buffer_size=4194304",
            "write_buffer_size=0",
            "write_buffer_size",
        ),
        (
            "block_restart_interval=8",
            "block_restart_interval=-1",
            "block_restart_interval",
        ),
        ("block_size=4096", "block_size=4294967296", "block_size"),
        ("format_version=4", "format_version=6", "format_version"),
    ] {
        assert!(text.contains(original), "fixture missing {original}");
        let altered = text.replacen(original, replacement, 1);
        assert_eq!(
            read_family_layouts(&altered),
            Err(LayoutError::InvalidValue(field))
        );
    }

    let zero_size = text.replacen("block_size=4096", "block_size=0", 1);
    assert_eq!(
        read_family_layouts(&zero_size).unwrap()["default"].block_size,
        0
    );
}

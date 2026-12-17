//! #3925. The field between two Vault serializers belongs to a different schema.
use node115_vaults_field_visitors::vault;

#[test]
fn vault_visitor_matches_the_target_on_the_bracketed_schema() {
    let rows = include_str!("bracket_115.tsv");
    assert_eq!(rows.lines().count(), 15);
    for line in rows.lines() {
        let (key, field) = line.split_once('\t').unwrap();
        let wanted = field.parse::<u8>().unwrap();
        assert_eq!(vault::visit_str_rmp(key).unwrap() as u8, wanted, "{key}");
        assert_eq!(
            vault::visit_bytes_rmp(key.as_bytes()).unwrap() as u8,
            wanted,
            "{key}"
        );
    }
}

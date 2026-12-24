// Exercise the same const method via both a runtime match and an indexed table.
use node115_db::db_hub::DbKind;

pub fn select(kind: DbKind) -> &'static [u8; 2] {
    kind.prefix_bytes()
}

pub static PREFIXES: [&[u8; 2]; DbKind::ALL.len()] = {
    let mut entries = [DbKind::ALL[0].prefix_bytes(); DbKind::ALL.len()];
    let mut i = 0;
    while i < entries.len() {
        entries[i] = DbKind::ALL[i].prefix_bytes();
        i += 1;
    }
    entries
};

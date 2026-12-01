use node115_db::rocks_db::file_inventory::{StorageFile::*, checkpoint_file};
#[test]
fn classifies_checkpoint_filenames_and_preserves_archive_identity() {
    let samples = [
        ("CURRENT", Current, 0),
        ("IDENTITY", Identity, 0),
        ("LOCK", Lock, 0),
        ("MANIFEST-000127", Manifest, 127),
        ("METADB-9", MetaDatabase, 9),
        ("OPTIONS-000128", Options, 128),
        ("OPTIONS-000128.dbtmp", Temporary, 128),
        ("000130.sst", Table, 130),
        ("000129.ldb", Table, 129),
        ("000131.blob", Blob, 131),
        ("000132.log", Wal { archived: false }, 132),
        ("archive/000132.log", Wal { archived: true }, 132),
        ("000133.dbtmp", Temporary, 133),
    ];
    for (name, kind, n) in samples {
        assert_eq!(checkpoint_file(name), Some((kind, n)));
    }
}
#[test]
fn excludes_unrelated_or_noncanonical_names() {
    for n in [
        "MANIFEST-1.tmp",
        "archive/000130.sst",
        "log",
        "123.sst.tmp",
        "1/.sst",
        "+2.log",
        "18446744073709551616.sst",
    ] {
        assert_eq!(checkpoint_file(n), None);
    }
}

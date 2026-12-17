use node115_db::rocks_db::file_inventory::{
    StorageFile::*, checkpoint_file, read_only_checkpoint_options,
};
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
fn excludes_names_outside_the_supported_syntax() {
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

#[test]
fn retains_rocksdb_aliases_without_treating_them_as_unique_paths() {
    for name in ["1.sst", "000001.sst", "0000000001.sst", "/000001.sst"] {
        assert_eq!(checkpoint_file(name), Some((Table, 1)), "{name}");
    }
    for name in ["MANIFEST-1", "MANIFEST-000001"] {
        assert_eq!(checkpoint_file(name), Some((Manifest, 1)), "{name}");
    }
    assert_eq!(
        checkpoint_file("/archive/1.log"),
        Some((Wal { archived: true }, 1))
    );
    assert_eq!(checkpoint_file("//000001.sst"), None);
}

#[test]
fn options_consume_a_decimal_prefix_after_testing_the_temporary_suffix() {
    assert_eq!(checkpoint_file("OPTIONS-12.bak"), Some((Options, 12)));
    assert_eq!(
        checkpoint_file("OPTIONS-12.bak.dbtmp"),
        Some((Temporary, 12))
    );
    assert_eq!(checkpoint_file("OPTIONS-12.dbtmp.bak"), Some((Options, 12)));
    assert_eq!(checkpoint_file("OPTIONS-+1"), None);
    assert_eq!(checkpoint_file("OPTIONS-.dbtmp"), None);
    assert_eq!(checkpoint_file("OPTIONS-18446744073709551616.bak"), None);
    assert_eq!(checkpoint_file("MANIFEST-12.bak"), None);
}

#[test]
fn read_only_options_probe_only_the_canonical_unsigned_maximum() {
    let names = [
        "OPTIONS-9",
        "OPTIONS-12.bak",
        "OPTIONS-13.dbtmp",
        "OPTIONS-000010",
        "MANIFEST-99",
    ];
    let row = read_only_checkpoint_options(names, |name| {
        assert_eq!(name, "OPTIONS-000012");
        Ok(0)
    })
    .unwrap();
    assert_eq!(row, Some((12, 0)));

    let names = ["OPTIONS-18446744073709551615", "OPTIONS-7"];
    let row = read_only_checkpoint_options(names, |name| {
        assert_eq!(name, "OPTIONS-18446744073709551615");
        Ok(8192)
    })
    .unwrap();
    assert_eq!(row, Some((u64::MAX, 8192)));
}

#[test]
fn read_only_options_skip_zero_and_propagate_the_selected_size_error() {
    for names in [
        &[][..],
        &[
            "OPTIONS-0",
            "OPTIONS-8.dbtmp",
            "OPTIONS-18446744073709551616",
        ],
    ] {
        let row = read_only_checkpoint_options(names.iter().copied(), |_| {
            panic!("unexpected size probe")
        });
        assert_eq!(row.unwrap(), None);
    }
    let error = read_only_checkpoint_options(["OPTIONS-000004", "OPTIONS-5"], |name| {
        assert_eq!(name, "OPTIONS-000005");
        Err(std::io::Error::from_raw_os_error(2))
    })
    .unwrap_err();
    assert_eq!(error.raw_os_error(), Some(2));
}

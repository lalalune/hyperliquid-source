#[test]
fn both_contexts() {
    let name = "é".repeat(50);
    let rows = || {
        vec![
            entry(9, 0, "root"),
            entry(10, i64::MIN, &name),
            entry(11, 1, &name),
            entry(12, 1, &name),
        ]
    };
    macro_rules! check {
        ($selector:ident, $offset:expr) => {{
            let mut ctx = DexRegistryCtx {
                prefix: [0; $offset],
                dex_table: rows(),
            };
            assert_eq!(
                $selector(&String::new(), &ctx).unwrap(),
                BTreeSet::from([AdmissionKey::Dex(9)])
            );
            assert_eq!(
                $selector(&name, &ctx).unwrap(),
                BTreeSet::from([AdmissionKey::Dex(11)])
            );
            assert!(matches!(
                $selector(&String::from("absent"), &ctx),
                Err(DispatchError::UnknownPdi)
            ));
            let long = name.clone() + "x";
            ctx.dex_table.clear();
            match $selector(&long, &ctx) {
                Err(DispatchError::NameTooLong(s)) => assert!(std::ptr::eq(s, &long)),
                _ => panic!("missing length rejection"),
            }
            assert!(std::panic::catch_unwind(|| $selector(&String::new(), &ctx).is_ok()).is_err());
        }};
    }
    check!(dex_name_key_7c0, 0x7c0);
    check!(dex_name_key_1330, 0x1330);
}

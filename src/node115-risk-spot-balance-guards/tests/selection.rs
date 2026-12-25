use node115_risk_spot_balance_guards::selection::collection_keys;

#[test]
fn lookup_order_and_singleton_alias() {
    let mut a = [0xdeadu64; 15];
    a[14] = 7;
    a[6] = 10;
    let mut b = [0xbeefu64; 20];
    b[19] = 10;
    b[3] = 0x0102030405060708;
    let mut c = b;
    c[19] = 11;
    c[3] = u64::MAX;
    assert_eq!(collection_keys(&[], &[b], 7, 10), Err(0x18));
    assert_eq!(collection_keys(&[a], &[], 6, 10), Err(0x18));
    assert_eq!(collection_keys(&[a], &[], 7, 10), Err(4));
    assert_eq!(collection_keys(&[a], &[b], 7, 11), Err(4));
    assert_eq!(collection_keys(&[a], &[c], 7, 11), Err(4));
    let same = collection_keys(&[a], &[b], 7, 10).unwrap();
    assert_eq!(same.tokens, [0x0102030405060708; 2]);
    assert_eq!(
        same.users,
        [[50, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8]; 2]
    );
    let pair = collection_keys(&[[0; 15], a], &[c, b], 7, 11).unwrap();
    assert_eq!(pair.tokens, [same.tokens[0], usize::MAX]);
    assert_eq!(pair.users[0], same.users[0]);
    assert_eq!(&pair.users[1][12..], &[255; 8]);
}

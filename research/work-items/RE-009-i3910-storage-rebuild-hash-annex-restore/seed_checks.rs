#[test]
fn seeded_helper_reference() {
    let rows = std::fs::read_to_string(std::env::var("SEED_REFERENCE").unwrap()).unwrap();
    let mut count=0;
    for line in rows.lines() {
        let a: Vec<u32> = line.split_whitespace().map(|x|x.parse().unwrap()).collect();
        let key: Vec<u8>=(0..a[0]).map(|i|(i*131+a[0]*17) as u8).collect();
        assert_eq!(hash_index::hash_with_seed(&key,a[1]),a[2],"length {} seed {}",a[0],a[1]);
        if a[1]==397 { assert_eq!(hash_index::key_hash(&key),a[2]); }
        count+=1;
    }
    assert_eq!(count,1548);
}

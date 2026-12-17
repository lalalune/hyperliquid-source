use crate::hash_index::{HashIndex, HashIndexBuilder, LookupHint, key_hash};
fn key(i: usize) -> Vec<u8> {
    (0..i%37).map(|j| ((i*73+j*131)^0xa5) as u8).collect()
}
fn hex(s: &str) -> Vec<u8> {
    s.as_bytes().chunks_exact(2).map(|b| u8::from_str_radix(std::str::from_utf8(b).unwrap(),16).unwrap()).collect()
}
fn hint(v: LookupHint) -> u8 { match v { LookupHint::Empty=>255, LookupHint::Collision=>254, LookupHint::Restart(x)=>x } }
#[test]
fn unchanged_public_cpp_reference() {
    let ratios=[0.75,1.0,0.0,-1.0,0.1,2.0,256.0];
    let fixture=std::fs::read_to_string(std::env::var("ANNEX_REFERENCE").unwrap()).unwrap();
    assert_eq!(fixture.lines().count(),84);
    for (c,line) in fixture.lines().enumerate() {
        let fields:Vec<_>=line.split_whitespace().collect();
        assert_eq!(fields[0].parse::<usize>().unwrap(),c);
        let mut b=HashIndexBuilder::new(ratios[c%7]);
        let n=(c/7)*13;
        for i in 0..n { b.add(&key(i),((i*17)%254) as u64); }
        let mut out=b"prefix".to_vec(); b.append_to(&mut out);
        assert_eq!(out,hex(fields[1]),"case {c}");
        let (prefix,v)=HashIndex::split_from(&out).unwrap(); assert_eq!(prefix,b"prefix");
        for (i,pair) in fields[2].split(',').enumerate() {
            let (h,r)=pair.split_once(':').unwrap();
            assert_eq!(key_hash(&key(i)),u32::from_str_radix(h,16).unwrap());
            assert_eq!(hint(v.lookup(&key(i))),u8::from_str_radix(r,16).unwrap());
        }
    }
}
#[test]
fn collision_lifecycle_and_limits() {
    let mut b=HashIndexBuilder::new(1000.0);
    let mut out=vec![]; b.append_to(&mut out); assert_eq!(out,[255,1,0]);
    for restart in [0,0] { b.add(b"same",restart); }
    out.clear(); b.append_to(&mut out); assert_eq!(out,[0,1,0]);
    b.add(b"same",253); b.add(b"same",0);
    out.clear(); b.append_to(&mut out); assert_eq!(out,[254,1,0]);
    let before=out.clone();
    for restart in [254,255,256,u64::MAX] { b.add(b"rejected",restart); assert!(!b.enabled()); }
    out.clear(); b.append_to(&mut out); assert_eq!(out,before);
    // Direct annex Reset differs from the enclosing caller's sticky-disable gate.
    b.reset(); assert!(b.enabled()); out.clear(); b.append_to(&mut out); assert_eq!(out,[255,1,0]);
    b.add(b"x",253); out.clear(); b.append_to(&mut out); assert_eq!(out,[253,1,0]);
}
#[test]
fn repeated_addition_and_native_conversion() {
    let mut b=HashIndexBuilder::new(0.75);
    for _ in 0..6 { b.add(b"",0); }
    assert_eq!(b.bucket_count(),7); // multiplying 6 * (4/3) would produce 9
    for (ratio,expected) in [(1.0/65534.0,65535),(1.0/65536.0,1),(f64::NAN,1),(f64::INFINITY,1),(f64::MIN_POSITIVE,1),(1.0/2147483648.0,1)] {
        let mut b=HashIndexBuilder::new(ratio); b.add(b"",0); assert_eq!(b.bucket_count(),expected);
    }
}
#[test]
fn guarded_parse_and_raw_bucket_values() {
    for bytes in [&[][..],&[0],&[0,0],&[255,0,0],&[255,2,0]] { assert!(HashIndex::split_from(bytes).is_none()); }
    assert!(HashIndex::split_from(&vec![0;65536]).is_none());
    for raw in 0..=255u8 {
        let bytes=[raw,1,0]; let (_,v)=HashIndex::split_from(&bytes).unwrap();
        assert_eq!(hint(v.lookup(b"any")),raw);
    }
    // Reader accepts even counts: no unobserved writer-policy restriction.
    let bytes=[3,3,2,0]; assert_eq!(hint(HashIndex::split_from(&bytes).unwrap().1.lookup(b"")),3);
    let mut bytes=vec![7;65535]; bytes[65533..].copy_from_slice(&1u16.to_le_bytes());
    assert_eq!(HashIndex::split_from(&bytes).unwrap().0.len(),65532);
}

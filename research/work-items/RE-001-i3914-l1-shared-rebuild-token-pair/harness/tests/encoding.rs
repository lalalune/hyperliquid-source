use token_pair_115::TokenSpec;

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i+2],16).unwrap()).collect()
}

#[test]
fn frozen_encoding_corpus_and_compact_negative() {
    // Prior corpus is reused unchanged; this checks encoding only, not hashing.
    let corpus = include_str!("../../../RE-005-node115-token-id-derivation/corpus.tsv");
    let mut count = 0;
    for line in corpus.lines().skip(1) {
        let f: Vec<_> = line.split('\t').collect();
        let name = if let Some(s) = f[2].strip_prefix("hex:") {
            unhex(s)
        } else {
            let (b,n) = f[2].strip_prefix("rep:").unwrap().split_once('*').unwrap();
            vec![unhex(b)[0]; n.parse().unwrap()]
        };
        let spec = TokenSpec { name: String::from_utf8(name).unwrap(), sz_decimals: f[3].parse().unwrap(), wei_decimals: f[4].parse().unwrap() };
        let index: u64 = f[5].parse().unwrap();
        let actual = rmp_serde::to_vec_named(&(&spec,index)).unwrap();
        assert_eq!(actual.len(),f[6].parse::<usize>().unwrap(),"{}",f[0]);
        if f[8] != "-" { assert_eq!(actual,unhex(f[8]),"{}",f[0]); }
        assert_ne!(actual,rmp_serde::to_vec(&(&spec,index)).unwrap(),"named mode must matter");
        count += 1;
    }
    assert_eq!(count,104);
}

#[test]
fn writer_errors_propagate_at_each_encoding_byte() {
    use std::io::{self,Write};
    struct Limited { left: usize, bytes: Vec<u8> }
    impl Write for Limited {
        fn write(&mut self,b: &[u8]) -> io::Result<usize> {
            if self.left == 0 { return Err(io::Error::other("test limit")); }
            let n = b.len().min(self.left);
            self.bytes.extend_from_slice(&b[..n]); self.left -= n; Ok(n)
        }
        fn flush(&mut self) -> io::Result<()> { Ok(()) }
    }
    let spec = TokenSpec { name: "é".repeat(16), sz_decimals: 128, wei_decimals: 255 };
    let pair = (&spec,u64::MAX);
    let expected = rmp_serde::to_vec_named(&pair).unwrap();
    for limit in 0..expected.len() {
        let mut out=Limited{left:limit,bytes:Vec::new()};
        assert!(rmp_serde::encode::write_named(&mut out,&pair).is_err());
        assert_eq!(out.bytes,expected[..limit]);
    }
    let mut out=Limited{left:expected.len(),bytes:Vec::new()};
    assert!(rmp_serde::encode::write_named(&mut out,&pair).is_ok());
    assert_eq!(out.bytes,expected);
}

#[test]
fn event_triple_width_boundaries() {
    let cases: &[(u64,&[u8])] = &[
        (0,&[0]), (127,&[127]), (128,&[0xcc,128]), (255,&[0xcc,255]),
        (256,&[0xcd,1,0]), (65535,&[0xcd,255,255]),
        (65536,&[0xce,0,1,0,0]), (u32::MAX as u64,&[0xce,255,255,255,255]),
        (1u64<<32,&[0xcf,0,0,0,1,0,0,0,0]),
        (u64::MAX,&[0xcf,255,255,255,255,255,255,255,255]),
    ];
    for &(a,aa) in cases { for &(b,bb) in cases { for &(c,cc) in cases {
        let actual = rmp_serde::to_vec_named(&(a,b,c)).unwrap();
        let expected = [&[0x93][..],aa,bb,cc].concat();
        assert_eq!(actual,expected);
        assert_ne!(actual,rmp_serde::to_vec_named(&(b,a)).unwrap());
    }}}
}

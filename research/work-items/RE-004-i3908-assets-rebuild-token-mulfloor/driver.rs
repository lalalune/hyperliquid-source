// MIT. Only independently compiled Rust is executed.
#[path = "probe.rs"] mod probe;
use node115_assets::{MetaError, SpotMeta, SpotTokenMeta, Token};
use std::io::{self, BufRead, Write};
fn main() {
    let mut out = io::BufWriter::new(io::stdout().lock());
    for line in io::stdin().lock().lines() {
        let v: Vec<u64> = line.unwrap().split_whitespace().map(|x| x.parse().unwrap()).collect();
        let (a,b,size,wei,mode)=(v[0],v[1],v[2] as u8,v[3] as u8,v[4]);
        let token = if mode==1 {0} else if mode==3 {u64::MAX} else {1};
        let mut meta=SpotMeta::new(vec![],vec![SpotTokenMeta {sz_decimals:255,wei_decimals:0},SpotTokenMeta {sz_decimals:size,wei_decimals:wei}]);
        if mode==1 || mode==2 {meta.tokens.clear();}
        let result=meta.token_mul_floor(a,Token(token),b);
        if let Ok(value)=result {
            let native=probe::Meta {opaque:[0;3],tokens:if token==0 {vec![]} else {(0..2).map(|_|probe::Token {opaque:[0;9],size,wei,tail:[0;0x158-0x4a]}).collect()}};
            let (fits,low)=probe::token_mul_floor(a,token as usize,b,&native);
            assert_eq!((fits!=0).then_some(low),value);
            if fits==0 {
                let divisor=if token==0 {1} else {10u64.pow((wei-size).into())};
                assert_eq!(low,(a/divisor).wrapping_mul(b));
            }
        }
        match result {
            Ok(Some(n))=>writeln!(out,"{n}"), Ok(None)=>writeln!(out,"overflow"),
            Err(MetaError::SpotTokenOutOfBounds {..})=>writeln!(out,"token"),
            Err(MetaError::TokenDecimalUnderflow {..})=>writeln!(out,"underflow"),
            Err(MetaError::Pow10Overflow(_))=>writeln!(out,"power"),
            other=>panic!("unexpected {other:?}"),
        }.unwrap();
    }
}

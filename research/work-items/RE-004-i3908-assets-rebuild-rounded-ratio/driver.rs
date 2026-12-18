//! MIT. Executes only authored native-layout and safe Rust recoveries.
#[path = "native.rs"] mod native;
use node115_assets::{SpotMeta, SpotTokenMeta, Token, MetaError};
use std::{io::{self, BufRead}, num::NonZeroU64};
fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    for line in io::stdin().lock().lines() {
        let line=line.unwrap();
        let v:Vec<u64>=line.split_whitespace().map(|x|x.parse().unwrap()).collect();
        let (amount, divisor, size, wei, token, up)=(v[0],v[1],v[2] as u8,v[3] as u8,v[4],v[5]!=0);
        let meta=SpotMeta::new(vec![],vec![SpotTokenMeta{sz_decimals:size,wei_decimals:wei};4]);
        let native=native::Meta{pairs:vec![],tokens:(0..4).map(|_|native::TokenRow{prefix:[0;9],size,wei,tail:[0;270]}).collect()};
        let Some(divisor)=NonZeroU64::new(divisor) else { println!("divide"); continue; };
        let got=meta.rounded_token_ratio(Token(token),amount,divisor,up);
        let raw=std::panic::catch_unwind(||native::rounded_ratio(amount,token as usize,divisor,up,&native));
        match got {
            Ok(value) => { assert_eq!(raw.unwrap(),value); match value {Some(n)=>println!("{n}"),None=>println!("overflow")}; }
            Err(MetaError::SpotTokenOutOfBounds{..})=>{assert!(raw.is_err());println!("index");}
            Err(MetaError::TokenDecimalUnderflow{..}|MetaError::Pow10Overflow(_))=>{assert!(raw.is_err());println!("ladder");}
            other=>panic!("unexpected {other:?}"),
        }
    }
}

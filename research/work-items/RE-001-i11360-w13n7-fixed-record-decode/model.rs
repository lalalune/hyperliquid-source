// Independently authored, MIT. Semantic adapter, not a native ABI replica.
use std::io::{self, Read};
#[derive(Debug)]
enum Error { Short(u64), Limit, Type(u8) }
struct Decoder<'a> { wire: &'a [u8], pos: usize, count: u64, limit: Option<u64> }
impl Decoder<'_> {
    fn charge(&mut self, n:u64)->Result<(),Error> {
        if let Some(limit)=self.limit {
            self.count=self.count.checked_add(n).ok_or(Error::Limit)?;
            if self.count>limit {return Err(Error::Limit)}
        }
        Ok(())
    }
    fn word(&mut self)->Result<u64,Error> {
        self.charge(8)?;
        let remaining=self.wire.len()-self.pos;
        if remaining==0 {return Err(Error::Short(1))}
        let marker=self.wire[self.pos];
        // The short reader consumes the marker before validating its type/tail.
        let slow=remaining<=8;
        if slow {self.pos+=1}
        let width=match marker {0..=250=>0,251=>2,252=>4,253=>8,
            254=>return Err(Error::Type(4)),_=>return Err(Error::Type(12))};
        if remaining<width+1 {return Err(Error::Short((width+1-remaining) as u64))}
        let start=self.pos+usize::from(!slow);
        let mut value=if width==0 {u64::from(marker)} else {0};
        for i in 0..width {value|=u64::from(self.wire[start+i])<<(i*8)}
        self.pos+=width+usize::from(!slow);
        Ok(value)
    }
    fn record(&mut self)->Result<([u8;2048],u64,u64),Error> {
        let first=self.word()?;
        let second=self.word()?;
        self.charge(2048)?;
        let remaining=self.wire.len()-self.pos;
        if remaining<2048 {return Err(Error::Short((2048-remaining) as u64))}
        let mut bytes=[0;2048];
        bytes.copy_from_slice(&self.wire[self.pos..self.pos+2048]);
        self.pos+=2048;
        Ok((bytes,first,second))
    }
}
fn main(){
    let mut input=String::new();io::stdin().read_to_string(&mut input).unwrap();
    for line in input.lines(){
        let f:Vec<_>=line.split_whitespace().collect();
        let wire:Vec<u8>=if f[3]=="-" {vec![]} else {f[3].as_bytes().chunks(2).map(|p|u8::from_str_radix(std::str::from_utf8(p).unwrap(),16).unwrap()).collect()};
        let mut d=Decoder{wire:&wire,pos:0,count:f[1].parse().unwrap(),limit:if f[0]=="1"{Some(f[2].parse().unwrap())}else{None}};
        let result=d.record();
        print!("{} {} ",d.pos,d.count);
        match result {
            Ok((bytes,a,b))=>{print!("ok {a} {b} ");for v in bytes {print!("{v:02x}")}println!();},
            Err(Error::Short(n))=>println!("short {n}"),
            Err(Error::Limit)=>println!("limit"),
            Err(Error::Type(found))=>println!("type 5 {found}"),
        }
    }
}

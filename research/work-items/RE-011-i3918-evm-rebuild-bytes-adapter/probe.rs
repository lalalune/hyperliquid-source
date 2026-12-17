use node115_read_precompile_result::bytes_adapter::{write_bytes, BytesWriter};
use std::{cell::RefCell, io::{self, BufRead}, rc::Rc};
struct Text { text: String, owned: bool, events: Rc<RefCell<Vec<String>>> }
impl AsRef<str> for Text { fn as_ref(&self)->&str { &self.text } }
impl Drop for Text { fn drop(&mut self) { if self.owned { self.events.borrow_mut().push("free".into()); } } }
struct Writer { cap: usize, out: Vec<u8>, fail: u64, owned: bool, events: Rc<RefCell<Vec<String>>> }
impl Writer {
    fn mark(&mut self, b: &[u8]) { self.cap=self.cap.max(self.out.len()+b.len()); self.out.extend_from_slice(b); }
    fn status(&self)->Result<(),[u64;2]> { if self.fail==2 {Ok(())} else {Err([self.fail, 0x123456789abcdef0])} }
}
impl BytesWriter for Writer {
    type Formatted=Text;
    fn format_bytes(&mut self,b:&[u8])->Text { self.events.borrow_mut().push(format!("format:{}",b.len())); Text{text:"stub".into(),owned:self.owned,events:self.events.clone()} }
    fn write_string(&mut self,s:&str)->Result<(),[u64;2]> { assert_eq!(s,"stub"); self.events.borrow_mut().push("string:4".into()); self.mark(&[0xc1,0x53]); self.status() }
    fn write_binary_header(&mut self,n:u32)->Result<(),[u64;2]> { self.events.borrow_mut().push(format!("header:{n}")); self.mark(&[0xc1,0x48]); self.status() }
    fn remaining(&self)->usize { self.cap-self.out.len() }
    fn reserve(&mut self,n:usize) { self.events.borrow_mut().push(format!("reserve:{n}")); self.cap=self.out.len()+n; }
    fn append_reserved(&mut self,b:&[u8]) { self.events.borrow_mut().push(format!("copy:{}",b.len())); self.out.extend_from_slice(b); }
}
fn main() {
    for line in io::stdin().lock().lines() {
        let v:Vec<u64>=line.unwrap().split_whitespace().map(|s|s.parse().unwrap()).collect();
        let (n,cap,len,human,fail,owned)=(v[0] as usize,v[1] as usize,v[2] as usize,v[3]!=0,v[4],v[5]!=0);
        let events=Rc::new(RefCell::new(vec![]));
        let mut w=Writer{cap,out:vec![0x71;len],fail,owned,events:events.clone()};
        let b:Vec<u8>=(0..n).map(|i|(i*73+19) as u8).collect();
        let r=write_bytes(&b,human,&mut w);
        let words=match r {Ok(())=>vec![0x8000000000000004],Err(e)=>e.to_vec()};
        println!("{}\t{}\t{}\t{}",w.out.iter().map(|b|format!("{b:02x}")).collect::<String>(),w.cap,words.iter().map(|x|format!("{x:016x}")).collect::<Vec<_>>().join(","),events.borrow().join(","));
    }
}

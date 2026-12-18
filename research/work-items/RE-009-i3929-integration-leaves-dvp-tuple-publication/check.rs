mod project;
use std::io::{self, BufRead};
fn unhex(s:&str)->Vec<u8>{(0..s.len()).step_by(2).map(|i|u8::from_str_radix(&s[i..i+2],16).unwrap()).collect()}
fn hex(b:&[u8])->String{b.iter().map(|v|format!("{v:02x}")).collect()}
fn main(){
 for line in io::stdin().lock().lines(){
  let line=line.unwrap();let a:Vec<_>=line.split_whitespace().collect();
  let cap:usize=a[0].parse().unwrap();let head:usize=a[1].parse().unwrap();let mut count:usize=a[2].parse().unwrap();
  let t:[u8;12]=unhex(a[3]).try_into().unwrap();let p:[u8;64]=unhex(a[4]).try_into().unwrap();
  let record=project::tuple_record(&t,&p);
  let mut storage=vec![[0xa5;80];cap];
  // Distinguishable existing events, not sorted by tag.
  for (i,r) in storage.iter_mut().enumerate(){r[72]=(i%6) as u8;}
  let before=storage.clone();let old=count;
  match project::append_reserved(&mut storage,head,&mut count,record){
   Err(())=>{assert_eq!(before,storage);assert_eq!(old,count);println!("refused|{}",hex(&record));}
   Ok(index)=>{
    let mut stream=Vec::new();
    for j in 0..count {stream.extend_from_slice(&(storage[(head+j)%cap][72] as u64).to_le_bytes());}
    for i in 0..cap {if i!=index {assert_eq!(before[i],storage[i]);}}
    println!("{index}:{count}|{}|{}",hex(&storage[index]),hex(&stream));
   }
  }
 }
}

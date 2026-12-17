// MIT. Independently authored conditional reduction, not native layout reconstruction.
use std::io::{self, BufRead};
fn main() {
 for line in io::stdin().lock().lines() {
  let line=line.unwrap(); let words:Vec<u64>=line.split_whitespace().map(|s|s.parse().unwrap()).collect();
  let mut total=0i64; let mut alerts=0; let mut status="return";
  for row in words.chunks_exact(4) {
   if row[0]!=0 || row[2]!=0 {continue;}
   if row[1]>i64::MAX as u64 || row[3]>i64::MAX as u64 {status="panic";break;}
   let delta=row[3] as i64-row[1] as i64;
   let wide=total as i128+delta as i128;
   if wide<i64::MIN as i128 || wide>i64::MAX as i128 {alerts+=1;}
   total=wide.clamp(i64::MIN as i128,i64::MAX as i128) as i64;
  }
  println!("{} {} {}",status,total,alerts);
 }
}

// MIT. Independently authored referral code-index search specialization.
use std::collections::VecDeque;
#[repr(C)]
pub struct Row { pub code: String, pub owner: [u8;20] }
#[no_mangle]
#[inline(never)]
pub fn code_search(rows: &VecDeque<Row>, code: &str) -> Result<usize,usize> {
    rows.binary_search_by(|row| row.code.as_str().cmp(code))
}
#[cfg(test)]
mod tests {
 use super::*;
 #[test]
 fn wrapped_prefixes_and_boundaries() {
  let words=["", "a", "aa", "aaa", "ab", "b", "z", "é", "λ", "🦀"];
  let queries=["", "\0", "a", "a\0", "aa", "aaa", "aaaa", "ab", "aba", "b", "c", "z", "zz", "é", "ê", "λ", "μ", "🦀", "🦁"];
  let mut cases=0;
  for mask in 0..(1<<words.len()) {
   let selected:Vec<_>=words.iter().enumerate().filter(|(i,_)|mask&(1<<i)!=0).map(|(_,s)|*s).collect();
   for spare in [0,1,3] {
    let capacity=selected.len()+spare;
    for head in 0..capacity.max(1) {
     let mut rows=VecDeque::with_capacity(capacity);
     // Advance the physical head while retaining one element, then remove it.
     for _ in 0..capacity { rows.push_back(Row{code:"stale".into(),owner:[0;20]}); }
     for _ in 0..head { let r=rows.pop_front().unwrap(); rows.push_back(r); }
     for (i,s) in selected.iter().enumerate() {rows[i]=Row{code:(*s).into(),owner:[i as u8;20]};}
     rows.truncate(selected.len());
     for q in queries {
      let expected=selected.iter().position(|s|*s==q).map(Ok).unwrap_or_else(||Err(selected.iter().filter(|s|**s<q).count()));
      assert_eq!(code_search(&rows,q),expected,"mask={mask} head={head} query={q:?}");
      cases+=1;
     }
    }
   }
  }
  println!("search cases={cases}");
 }
}

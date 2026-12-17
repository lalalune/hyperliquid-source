mod history;
include!("alloc.rs");
#[unsafe(no_mangle)]
pub fn probe(rows:history::Heights<'_>, n:usize)->Vec<&u64>{rows.map(|(k,_)|k).take(n).collect()}
fn main(){std::hint::black_box(probe as fn(_,_)->_);}

#[cfg(test)]
mod cases;

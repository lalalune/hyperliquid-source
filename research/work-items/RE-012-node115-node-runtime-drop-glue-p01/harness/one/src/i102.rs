use crate::*;
pub struct N { a: String, b: String, c: String, d: String, e: [String; 2], z: [u64; 2] }
pub struct W(Vec<N>);
pins!(W, N, [N; 2]);

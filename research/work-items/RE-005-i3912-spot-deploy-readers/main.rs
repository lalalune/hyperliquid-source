// Consumer of the two SpotDeployAction readers. maps, bulk, queues, Small and h only shape the codegen units (see README.md).
mod maps {
use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box;
pub fn change<K: Ord + Clone, V: Clone>(
    m: &mut BTreeMap<K, V>,
    s: &mut BTreeSet<K>,
    k: K,
    v: V,
) -> Vec<(K, V)> {
    if let Some(old) = m.insert(k.clone(), v.clone()) {
        m.entry(k.clone()).and_modify(|x| *x = old).or_insert(v);
    }
    s.insert(k.clone());
    m.retain(|x, _| s.contains(x));
    s.remove(&k);
    let copy = m.clone();
    m.remove(&k);
    copy.range(k..)
        .map(|(a, b)| (a.clone(), b.clone()))
        .collect()
}

macro_rules! keep { ($($k:ty, $v:ty;)*) => { pub fn keep() { $(black_box(change::<$k, $v> as fn(_, _, _, _) -> _);)* } } }
keep! { u64, String; [u8; 32], Vec<u8>; [u8; 20], u64; String, u64; u8, Vec<u64>; u32, u64; }
}
mod bulk {
use std::hint::black_box;
#[inline(never)] pub fn push<const K: usize>(v: &mut Vec<[u8; K]>, x: [u8; K]) { v.push(x); }
#[inline(never)] pub fn edit<const K: usize>(v: &mut Vec<[u8; K]>, x: [u8; K]) { v.insert(1, x); v.retain(|y| y[0] != 7); v.dedup(); v.resize(9, x); v.truncate(3); v.remove(0); }
macro_rules! push { ($($t:literal)*) => { pub fn keep1() { $(black_box(push::<$t> as fn(_, _));)* } } }
macro_rules! edit { ($($t:literal)*) => { pub fn keep2() { $(black_box(edit::<$t> as fn(_, _));)* } } }
push! { 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63 64 65 66 67 68 69 70 71 72 73 74 75 76 77 78 79 80 81 82 83 84 85 86 87 88 89 90 91 92 93 94 95 96 97 98 99 100 101 102 103 104 105 106 107 108 109 110 111 112 113 114 115 116 117 118 119 120 121 122 123 124 125 126 127 128 129 130 131 132 133 134 135 136 137 138 139 140 141 142 143 144 145 146 147 148 149 150 151 152 153 154 155 156 157 158 159 160 161 162 163 164 165 166 167 168 169 170 171 172 173 174 175 176 177 178 179 180 181 182 183 184 185 186 187 188 189 190 191 192 193 194 195 196 197 198 199 200 201 202 203 204 205 206 207 208 209 210 211 212 213 214 215 216 217 218 219 220 221 222 223 224 225 226 227 228 229 230 231 232 233 234 235 236 237 238 239 240 241 242 243 244 245 246 247 248 249 250 251 252 253 254 255 256 257 258 259 260 261 262 263 264 265 266 267 268 269 270 271 272 273 274 275 276 277 278 279 280 281 282 283 284 285 286 287 288 289 290 291 292 293 294 295 296 297 298 299 300 }
edit! { 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 }
}
mod queues {
use std::collections::VecDeque;
use std::hint::black_box;
pub fn turn<T: Clone>(q: &mut VecDeque<T>, x: T) -> VecDeque<T> {
    q.push_back(x.clone());
    q.push_front(x.clone());
    q.insert(1, x);
    q.pop_front();
    q.retain(|_| true);
    let mut w = q.clone();
    w.extend(q.drain(1..));
    w.rotate_left(1);
    w.make_contiguous();
    w
}
macro_rules! keep { ($($t:ty;)*) => { pub fn keep() { $(black_box(turn::<$t> as fn(_, _) -> _);)* } } }
keep! { u32; u64; Vec<u64>; [u8; 32]; [u32; 3]; [u64; 8]; [u64; 7]; u16; (u64, Box<String>); [u64; 6]; (u8, u32); [u64; 3]; [u8; 7]; String; (u8, String); u128; (u64, [u8; 20]); [u64; 5]; (u32, u64); [u8; 9]; }
}

use node115_alt_trading_action_deserialize::{deploy::*, payloads::*, user::*, outcome::*, validator::*, types::*};
use serde::Deserialize;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Deserialize)]
pub struct X0 { pub f0: bool }
#[derive(Deserialize)]
pub struct X1 { pub f0: i64, pub f1: Vec<(u64, String)>, pub f2: u64, pub f3: Option<u64>, pub f4: u64, pub f5: Option<String>, pub f6: String, pub f7: Option<String> }
#[derive(Deserialize)]
pub struct UU { pub a: u64, pub b: u64, pub c: Option<u64> }
#[derive(Deserialize)]
#[serde(tag = "type")]
pub enum Small {
    V0(TokenSpec),
    V1(UU),
    V2(X0),
    V3(X1),
    SpotDeploy(SpotDeployAction),
}
fn a(b: &[u8]) -> serde_json::Result<Small> { serde_json::from_slice(b) }
fn m(b: &[u8]) -> Result<Small, rmp_serde::decode::Error> { rmp_serde::from_slice(b) }
fn h(s: node115_alt_trading_action_deserialize::unvalidated::Unvalidated<TokenSpec>, f: fn(u64) -> u64, t: u64) -> (node115_alt_trading_action_deserialize::unvalidated::Unvalidated<TokenSpec>, u64) { hold(s, f, t) }
fn main() {
    black_box(h as fn(_, _, _) -> _);
    maps::keep(); bulk::keep1(); bulk::keep2(); queues::keep();
    black_box(a as fn(_) -> _);
    black_box(m as fn(_) -> _);
}

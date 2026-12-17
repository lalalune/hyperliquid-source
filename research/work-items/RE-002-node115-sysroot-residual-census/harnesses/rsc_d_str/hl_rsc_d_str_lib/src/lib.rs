#![forbid(unsafe_code)]
#![allow(dead_code, clippy::all)]
//! Partition D std-only probes: every function body below uses std/core/alloc types only
//! (no closures except where noted as std fn items).
use std::collections::{BTreeMap, VecDeque, HashMap};
use std::hint::black_box as bb;
use std::sync::Arc;
use std::rc::Rc;

// ---------- str patterns ----------
#[inline(never)] pub fn s_find_char(s: &str, c: char) -> Option<usize> { s.find(c) }
#[inline(never)] pub fn s_rfind_char(s: &str, c: char) -> Option<usize> { s.rfind(c) }
#[inline(never)] pub fn s_find_str(s: &str, p: &str) -> Option<usize> { s.find(p) }
#[inline(never)] pub fn s_rfind_str(s: &str, p: &str) -> Option<usize> { s.rfind(p) }
#[inline(never)] pub fn s_contains_str(s: &str, p: &str) -> bool { s.contains(p) }
#[inline(never)] pub fn s_contains_lit(s: &str) -> bool { s.contains("chunked") }
#[inline(never)] pub fn s_contains_char(s: &str, c: char) -> bool { s.contains(c) }
#[inline(never)] pub fn s_split_char_count(s: &str) -> usize { s.split(',').count() }
#[inline(never)] pub fn s_split_char_vec(s: &str) -> Vec<&str> { s.split(',').collect() }
#[inline(never)] pub fn s_split_char_vec2(s: &str, c: char) -> Vec<&str> { s.split(c).collect() }
#[inline(never)] pub fn s_split_ws_vec(s: &str) -> Vec<&str> { s.split(' ').collect() }
#[inline(never)] pub fn s_split_str_vec<'a>(s: &'a str, p: &str) -> Vec<&'a str> { s.split(p).collect() }
#[inline(never)] pub fn s_split_str_owned(s: &str, p: &str) -> Vec<String> { s.split(p).map(String::from).collect() }
#[inline(never)] pub fn s_split_char_owned(s: &str, c: char) -> Vec<String> { s.split(c).map(str::to_string).collect() }
#[inline(never)] pub fn s_split_char_owned2(s: &str) -> Vec<String> { s.split(',').map(String::from).collect() }
#[inline(never)] pub fn s_split_char_trim(s: &str) -> Vec<&str> { s.split(',').map(str::trim).collect() }
#[inline(never)] pub fn s_splitn_char(s: &str, c: char) -> Vec<&str> { s.splitn(2, c).collect() }
#[inline(never)] pub fn s_splitn_str<'a>(s: &'a str, p: &str) -> Vec<&'a str> { s.splitn(2, p).collect() }
#[inline(never)] pub fn s_rsplit_char(s: &str, c: char) -> Option<&str> { s.rsplit(c).next() }
#[inline(never)] pub fn s_rsplitn_char(s: &str, c: char) -> Vec<&str> { s.rsplitn(2, c).collect() }
#[inline(never)] pub fn s_split_once_char(s: &str, c: char) -> Option<(&str, &str)> { s.split_once(c) }
#[inline(never)] pub fn s_split_once_str<'a>(s: &'a str, p: &str) -> Option<(&'a str, &'a str)> { s.split_once(p) }
#[inline(never)] pub fn s_rsplit_once_char(s: &str, c: char) -> Option<(&str, &str)> { s.rsplit_once(c) }
#[inline(never)] pub fn s_rsplit_once_str<'a>(s: &'a str, p: &str) -> Option<(&'a str, &'a str)> { s.rsplit_once(p) }
#[inline(never)] pub fn s_split_term(s: &str) -> Vec<&str> { s.split_terminator('\n').collect() }
#[inline(never)] pub fn s_lines(s: &str) -> Vec<&str> { s.lines().collect() }
#[inline(never)] pub fn s_matches(s: &str, p: &str) -> usize { s.matches(p).count() }
#[inline(never)] pub fn s_matches_char(s: &str, c: char) -> usize { s.matches(c).count() }
#[inline(never)] pub fn s_match_indices<'a>(s: &'a str, p: &str) -> Vec<(usize, &'a str)> { s.match_indices(p).collect() }
#[inline(never)] pub fn s_replace_str(s: &str, a: &str, b: &str) -> String { s.replace(a, b) }
#[inline(never)] pub fn s_replace_char(s: &str, a: char, b: &str) -> String { s.replace(a, b) }
#[inline(never)] pub fn s_replacen_str(s: &str, a: &str, b: &str) -> String { s.replacen(a, b, 1) }
#[inline(never)] pub fn s_trim_matches(s: &str, c: char) -> &str { s.trim_matches(c) }
#[inline(never)] pub fn s_trim_start_matches<'a>(s: &'a str, p: &str) -> &'a str { s.trim_start_matches(p) }
#[inline(never)] pub fn s_trim_end_matches<'a>(s: &'a str, p: &str) -> &'a str { s.trim_end_matches(p) }
#[inline(never)] pub fn s_trim_end_char(s: &str, c: char) -> &str { s.trim_end_matches(c) }
#[inline(never)] pub fn s_strip_prefix<'a>(s: &'a str, p: &str) -> Option<&'a str> { s.strip_prefix(p) }
#[inline(never)] pub fn s_strip_suffix<'a>(s: &'a str, p: &str) -> Option<&'a str> { s.strip_suffix(p) }
#[inline(never)] pub fn s_split_whitespace_fn(s: &str) -> Vec<&str> { s.split(char::is_whitespace).collect() }
#[inline(never)] pub fn s_split_chars(s: &str) -> Vec<&str> { s.split(&[',', ' '][..]).collect() }
#[inline(never)] pub fn s_split_arr(s: &str) -> Vec<&str> { s.split([',', ';']).collect() }
#[inline(never)] pub fn s_split_string<'a>(s: &'a str, p: &String) -> Vec<&'a str> { s.split(p).collect() }
#[inline(never)] pub fn s_split_str_last(s: &str) -> Option<&str> { s.split("::").last() }
#[inline(never)] pub fn s_split_char_last(s: &str) -> Option<&str> { s.split('/').last() }
#[inline(never)] pub fn s_split_char_nth(s: &str, n: usize) -> Option<&str> { s.split(' ').nth(n) }
#[inline(never)] pub fn s_split_str_nth(s: &str, n: usize) -> Option<&str> { s.split(", ").nth(n) }
#[inline(never)] pub fn s_find_lit(s: &str) -> Option<usize> { s.find("://") }
#[inline(never)] pub fn s_eq_ignore(s: &str) -> bool { s.contains("keep-alive") || s.contains("close") }
pub fn pin_patterns() {
    bb(<std::str::Split<'static, char> as Iterator>::next as fn(&mut std::str::Split<'static, char>) -> Option<&'static str>);
    bb(<std::str::Split<'static, &'static str> as Iterator>::next as fn(&mut std::str::Split<'static, &'static str>) -> Option<&'static str>);
    bb(<std::str::SplitN<'static, char> as Iterator>::next as fn(&mut std::str::SplitN<'static, char>) -> Option<&'static str>);
    bb(<std::str::SplitN<'static, &'static str> as Iterator>::next as fn(&mut std::str::SplitN<'static, &'static str>) -> Option<&'static str>);
    bb(<std::str::RSplit<'static, char> as Iterator>::next as fn(&mut std::str::RSplit<'static, char>) -> Option<&'static str>);
    bb(<std::str::Split<'static, char> as DoubleEndedIterator>::next_back as fn(&mut std::str::Split<'static, char>) -> Option<&'static str>);
    bb(<std::str::Matches<'static, &'static str> as Iterator>::next as fn(&mut std::str::Matches<'static, &'static str>) -> Option<&'static str>);
    bb(<std::str::MatchIndices<'static, &'static str> as Iterator>::next as fn(&mut std::str::MatchIndices<'static, &'static str>) -> Option<(usize, &'static str)>);
    bb(<std::str::Split<'static, fn(char) -> bool> as Iterator>::next as fn(&mut std::str::Split<'static, fn(char) -> bool>) -> Option<&'static str>);
    bb(<std::str::SplitTerminator<'static, char> as Iterator>::next as fn(&mut std::str::SplitTerminator<'static, char>) -> Option<&'static str>);
    bb(<std::str::Split<'static, &'static [char]> as Iterator>::next as fn(&mut std::str::Split<'static, &'static [char]>) -> Option<&'static str>);
    bb(<std::str::Split<'static, [char; 2]> as Iterator>::next as fn(&mut std::str::Split<'static, [char; 2]>) -> Option<&'static str>);
}

// ---------- char ----------
#[inline(never)] pub fn c_enc(c: char, b: &mut [u8]) -> usize { c.encode_utf8(b).len() }
#[inline(never)] pub fn c_enc_off(c: char, b: &mut [u8; 128], n: usize) -> usize { c.encode_utf8(&mut b[n..]).len() }
#[inline(never)] pub fn c_enc16(c: char, b: &mut [u16]) -> usize { c.encode_utf16(b).len() }

// ---------- Arc / Rc ----------
#[inline(never)] pub fn a_make_mut_s(a: &mut Arc<String>) -> &mut String { Arc::make_mut(a) }
#[inline(never)] pub fn a_make_mut_v(a: &mut Arc<Vec<u8>>) -> &mut Vec<u8> { Arc::make_mut(a) }
#[inline(never)] pub fn a_make_mut_u(a: &mut Arc<u64>) -> &mut u64 { Arc::make_mut(a) }
#[inline(never)] pub fn a_make_mut_str(a: &mut Arc<str>) -> &mut str { Arc::make_mut(a) }
#[inline(never)] pub fn a_make_mut_sl(a: &mut Arc<[u8]>) -> &mut [u8] { Arc::make_mut(a) }
#[inline(never)] pub fn a_make_mut_bt(a: &mut Arc<BTreeMap<String, String>>) -> &mut BTreeMap<String, String> { Arc::make_mut(a) }
#[inline(never)] pub fn a_make_mut_hm(a: &mut Arc<HashMap<String, u64>>) -> &mut HashMap<String, u64> { Arc::make_mut(a) }
#[inline(never)] pub fn a_make_mut_vs(a: &mut Arc<Vec<String>>) -> &mut Vec<String> { Arc::make_mut(a) }
#[inline(never)] pub fn r_make_mut_s(a: &mut Rc<String>) -> &mut String { Rc::make_mut(a) }
#[inline(never)] pub fn a_from_str(s: &str) -> Arc<str> { Arc::from(s) }
#[inline(never)] pub fn a_from_slice(s: &[u8]) -> Arc<[u8]> { Arc::from(s) }
#[inline(never)] pub fn a_from_vec(s: Vec<String>) -> Arc<[String]> { Arc::from(s) }
#[inline(never)] pub fn a_from_iter(s: &[u64]) -> Arc<[u64]> { s.iter().copied().collect() }
#[inline(never)] pub fn a_from_iter_s(s: &[String]) -> Arc<[String]> { s.iter().cloned().collect() }

// ---------- arrays ----------
#[inline(never)] pub fn ar_clone_s2(a: &[String; 2]) -> [String; 2] { a.clone() }
#[inline(never)] pub fn ar_clone_s3(a: &[String; 3]) -> [String; 3] { a.clone() }
#[inline(never)] pub fn ar_clone_s4(a: &[String; 4]) -> [String; 4] { a.clone() }
#[inline(never)] pub fn ar_clone_v2(a: &[Vec<u8>; 2]) -> [Vec<u8>; 2] { a.clone() }
#[inline(never)] pub fn ar_clone_v2u(a: &[Vec<u64>; 2]) -> [Vec<u64>; 2] { a.clone() }
#[inline(never)] pub fn ar_clone_os2(a: &[Option<String>; 2]) -> [Option<String>; 2] { a.clone() }
#[inline(never)] pub fn ar_clone_vs2(a: &[Vec<String>; 2]) -> [Vec<String>; 2] { a.clone() }
#[inline(never)] pub fn ar_try_from(v: Vec<String>) -> Result<[String; 2], Vec<String>> { v.try_into() }
#[inline(never)] pub fn ar_map_s(a: [u64; 2]) -> [String; 2] { a.map(|x| x.to_string()) }

// ---------- slices / vec ----------
#[inline(never)] pub fn sl_repeat_u8(a: &[u8], n: usize) -> Vec<u8> { a.repeat(n) }
#[inline(never)] pub fn sl_repeat_u64(a: &[u64], n: usize) -> Vec<u64> { a.repeat(n) }
#[inline(never)] pub fn sl_repeat_u32(a: &[u32], n: usize) -> Vec<u32> { a.repeat(n) }
#[inline(never)] pub fn st_repeat(a: &str, n: usize) -> String { a.repeat(n) }
#[inline(never)] pub fn sl_concat_s(a: &[String]) -> String { a.concat() }
#[inline(never)] pub fn sl_concat_str(a: &[&str]) -> String { a.concat() }
#[inline(never)] pub fn sl_join_s(a: &[String], sep: &str) -> String { a.join(sep) }
#[inline(never)] pub fn sl_join_str(a: &[&str], sep: &str) -> String { a.join(sep) }
#[inline(never)] pub fn sl_join_s_lit(a: &[String]) -> String { a.join(", ") }
#[inline(never)] pub fn sl_concat_v(a: &[Vec<u8>]) -> Vec<u8> { a.concat() }
#[inline(never)] pub fn sl_concat_vu(a: &[Vec<u64>]) -> Vec<u64> { a.concat() }
#[inline(never)] pub fn sl_concat_vs(a: &[Vec<String>]) -> Vec<String> { a.concat() }
#[inline(never)] pub fn v_drain_u8(v: &mut Vec<u8>, a: usize, b: usize) -> Vec<u8> { v.drain(a..b).collect() }
#[inline(never)] pub fn v_drain_to_u8(v: &mut Vec<u8>, b: usize) { v.drain(..b); }
#[inline(never)] pub fn v_drain_to_u64(v: &mut Vec<u64>, b: usize) { v.drain(..b); }
#[inline(never)] pub fn v_drain_to_s(v: &mut Vec<String>, b: usize) { v.drain(..b); }
#[inline(never)] pub fn s_drain_to(v: &mut String, b: usize) { v.drain(..b); }
#[inline(never)] pub fn s_replace_range(v: &mut String, a: usize, b: usize, r: &str) { v.replace_range(a..b, r); }
#[inline(never)] pub fn v_ext_within(v: &mut Vec<u8>, a: usize, b: usize) { v.extend_from_within(a..b); }
#[inline(never)] pub fn dq_range_u64(d: &VecDeque<u64>, a: usize, b: usize) -> u64 { d.range(a..b).sum() }
#[inline(never)] pub fn dq_drain_s(d: &mut VecDeque<String>, b: usize) { d.drain(..b); }
#[inline(never)] pub fn dq_drain_u64(d: &mut VecDeque<u64>, b: usize) { d.drain(..b); }
#[inline(never)] pub fn dq_clone_s(d: &VecDeque<String>) -> VecDeque<String> { d.clone() }
#[inline(never)] pub fn dq_clone_u64(d: &VecDeque<u64>) -> VecDeque<u64> { d.clone() }
#[inline(never)] pub fn dq_clone_u32u64(d: &VecDeque<(u32, u64)>) -> VecDeque<(u32, u64)> { d.clone() }
#[inline(never)] pub fn dq_clone_a5(d: &VecDeque<[u64; 5]>) -> VecDeque<[u64; 5]> { d.clone() }
#[inline(never)] pub fn dq_clone_t5(d: &VecDeque<(u64, u64, u64, u64, u8)>) -> VecDeque<(u64, u64, u64, u64, u8)> { d.clone() }

// ---------- sums ----------
#[inline(never)] pub fn sum_vals(m: &HashMap<String, u64>) -> u64 { m.values().sum() }
#[inline(never)] pub fn sum_bt_vals(m: &BTreeMap<String, u64>) -> u64 { m.values().sum() }
#[inline(never)] pub fn sum_lens(v: &[String]) -> usize { v.iter().map(String::len).sum() }
#[inline(never)] pub fn sum_dq(v: &VecDeque<u64>) -> u64 { v.iter().sum() }

// ---------- to_string ----------
#[inline(never)] pub fn ts_f64(x: &f64) -> String { x.to_string() }
#[inline(never)] pub fn ts_ip(x: &std::net::IpAddr) -> String { x.to_string() }
#[inline(never)] pub fn ts_sock(x: &std::net::SocketAddr) -> String { x.to_string() }
#[inline(never)] pub fn ts_ioerr(x: &std::io::Error) -> String { x.to_string() }
#[inline(never)] pub fn ts_pie(x: &std::num::ParseIntError) -> String { x.to_string() }

pub fn run_all(n: usize) -> usize {
    pin_patterns();
    let s = format!("{n},a b;c::d\n");
    let mut k = 0usize;
    k += s_find_char(&s, ',').unwrap_or(0) + s_rfind_char(&s, ';').unwrap_or(0) + s_find_str(&s, "::").unwrap_or(0) + s_rfind_str(&s, "b;").unwrap_or(0);
    k += s_contains_str(&s, "cd") as usize + s_contains_lit(&s) as usize + s_contains_char(&s, 'x') as usize + s_split_char_count(&s);
    k += s_split_char_vec(&s).len() + s_split_char_vec2(&s, ';').len() + s_split_ws_vec(&s).len() + s_split_str_vec(&s, "::").len();
    k += s_split_str_owned(&s, "::").len() + s_split_char_owned(&s, ' ').len() + s_split_char_owned2(&s).len() + s_split_char_trim(&s).len();
    k += s_splitn_char(&s, ' ').len() + s_splitn_str(&s, "::").len() + s_rsplit_char(&s, ':').map_or(0, str::len) + s_rsplitn_char(&s, ':').len();
    k += s_split_once_char(&s, ',').is_some() as usize + s_split_once_str(&s, "::").is_some() as usize + s_rsplit_once_char(&s, ',').is_some() as usize + s_rsplit_once_str(&s, "::").is_some() as usize;
    k += s_split_term(&s).len() + s_lines(&s).len() + s_matches(&s, "b") + s_matches_char(&s, 'b') + s_match_indices(&s, ":").len();
    k += s_replace_str(&s, "a", "bb").len() + s_replace_char(&s, 'a', "x").len() + s_replacen_str(&s, "a", "c").len();
    k += s_trim_matches(&s, '1').len() + s_trim_start_matches(&s, "1").len() + s_trim_end_matches(&s, "\n").len() + s_trim_end_char(&s, '\n').len();
    k += s_strip_prefix(&s, "1").map_or(0, str::len) + s_strip_suffix(&s, "\n").map_or(0, str::len) + s_split_whitespace_fn(&s).len() + s_split_chars(&s).len() + s_split_arr(&s).len();
    let p = String::from("::");
    k += s_split_string(&s, &p).len() + s_split_str_last(&s).map_or(0, str::len) + s_split_char_last(&s).map_or(0, str::len) + s_split_char_nth(&s, 1).map_or(0, str::len) + s_split_str_nth(&s, 1).map_or(0, str::len);
    k += s_find_lit(&s).unwrap_or(0) + s_eq_ignore(&s) as usize;
    let mut buf = [0u8; 128];
    k += c_enc('é', &mut buf[..n.min(4)]) + c_enc_off('x', &mut buf, n.min(100));
    let mut b16 = [0u16; 2]; k += c_enc16('x', &mut b16[..n.min(2)]);
    let mut a1 = Arc::new(s.clone()); let _a2 = a1.clone(); k += a_make_mut_s(&mut a1).len();
    let mut a3 = Arc::new(vec![1u8; n]); k += a_make_mut_v(&mut a3).len();
    let mut a4 = Arc::new(n as u64); k += *a_make_mut_u(&mut a4) as usize;
    let mut a5: Arc<str> = a_from_str(&s); let _a6 = a5.clone(); k += a_make_mut_str(&mut a5).len();
    let mut a7: Arc<[u8]> = a_from_slice(s.as_bytes()); let _a8 = a7.clone(); k += a_make_mut_sl(&mut a7).len();
    let mut a9 = Arc::new(BTreeMap::new()); k += a_make_mut_bt(&mut a9).len();
    let mut a10 = Arc::new(HashMap::new()); k += a_make_mut_hm(&mut a10).len();
    let mut a11 = Arc::new(vec![s.clone()]); k += a_make_mut_vs(&mut a11).len();
    let mut r1 = Rc::new(s.clone()); k += r_make_mut_s(&mut r1).len();
    k += a_from_vec(vec![s.clone()]).len() + a_from_iter(&[1, 2]).len() + a_from_iter_s(&[s.clone()]).len();
    let sa = [s.clone(), s.clone()]; k += ar_clone_s2(&sa)[0].len();
    k += ar_clone_s3(&[s.clone(), s.clone(), s.clone()])[0].len() + ar_clone_s4(&[s.clone(), s.clone(), s.clone(), s.clone()])[0].len();
    k += ar_clone_v2(&[vec![1u8], vec![2u8]])[0].len() + ar_clone_v2u(&[vec![1u64], vec![2u64]])[0].len() + ar_clone_os2(&[None, Some(s.clone())])[0].is_some() as usize + ar_clone_vs2(&[vec![], vec![]])[0].len();
    k += ar_try_from(vec![s.clone(), s.clone()]).map_or(0, |a| a.len()) + ar_map_s([1, 2])[0].len();
    k += sl_repeat_u8(b"ab", n).len() + sl_repeat_u64(&[1, 2], n).len() + sl_repeat_u32(&[1], n).len() + st_repeat("ab", n).len();
    let vs = vec![s.clone(), s.clone()]; let vr: Vec<&str> = vec!["a", "b"];
    k += sl_concat_s(&vs).len() + sl_concat_str(&vr).len() + sl_join_s(&vs, ",").len() + sl_join_str(&vr, ",").len() + sl_join_s_lit(&vs).len();
    k += sl_concat_v(&[vec![1u8], vec![2u8]]).len() + sl_concat_vu(&[vec![1u64]]).len() + sl_concat_vs(&[vs.clone()]).len();
    let mut v8 = vec![1u8; n + 4]; k += v_drain_u8(&mut v8, 1, 2).len(); v_drain_to_u8(&mut v8, 1); v_ext_within(&mut v8, 0, 1);
    let mut v64 = vec![1u64; n + 4]; v_drain_to_u64(&mut v64, 1); let mut vss = vs.clone(); v_drain_to_s(&mut vss, 1);
    let mut st = s.clone(); s_drain_to(&mut st, 1); s_replace_range(&mut st, 0, 1, "zz"); k += st.len();
    let mut dq: VecDeque<u64> = (0..n as u64).collect(); k += dq_range_u64(&dq, 0, 1) as usize; dq_drain_u64(&mut dq, 1);
    let mut dqs: VecDeque<String> = vs.iter().cloned().collect(); k += dq_clone_s(&dqs).len(); dq_drain_s(&mut dqs, 1);
    k += dq_clone_u64(&dq).len() + dq_clone_u32u64(&VecDeque::from(vec![(1, 2)])).len() + dq_clone_a5(&VecDeque::from(vec![[1; 5]])).len() + dq_clone_t5(&VecDeque::from(vec![(1, 2, 3, 4, 5)])).len();
    let mut hm = HashMap::new(); hm.insert(s.clone(), 1u64); k += sum_vals(&hm) as usize;
    let mut bt = BTreeMap::new(); bt.insert(s.clone(), 1u64); k += sum_bt_vals(&bt) as usize + sum_lens(&vs) + sum_dq(&dq) as usize;
    k += ts_f64(&(n as f64)).len() + ts_ip(&"1.2.3.4".parse().unwrap()).len() + ts_sock(&"1.2.3.4:5".parse().unwrap()).len();
    k += ts_ioerr(&std::io::Error::other("x")).len() + ts_pie(&"x".parse::<u8>().unwrap_err()).len();
    bb(k)
}

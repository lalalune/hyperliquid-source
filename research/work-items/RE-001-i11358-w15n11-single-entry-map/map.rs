// SPDX-License-Identifier: MIT
// Independently authored from #115 instructions. Callback boundaries are opaque.
use std::cell::RefCell;
use std::io::{self, BufRead};
const NONE: u64 = 1 << 63;
#[derive(Clone, Copy, Debug)]
pub struct Entry { pub key: [u64; 3], pub value: [u64; 9] }
pub trait Helpers {
    fn release(&mut self, pointer: u64, size: u64, flags: u64);
    fn value_drop(&mut self, value: &[u64; 9]);
    fn iterator_drop(&mut self, capacity: u64, pointer: u64, cursor: u64, end: u64);
    fn invalid_map(&mut self) -> u64;
    fn visit(&mut self, out: &mut [u64; 22], entry: Entry);
    fn overflow(&mut self, location: u8) -> !;
}
struct Key<'a, 'h> { words: [u64; 3], helpers: &'a RefCell<&'h mut dyn Helpers>, live: bool }
impl Drop for Key<'_, '_> { fn drop(&mut self) {
    if self.live && self.words[0] != 0 { self.helpers.borrow_mut().release(self.words[1], self.words[0], 0); }
}}
struct Value<'a, 'h> { words: [u64; 9], helpers: &'a RefCell<&'h mut dyn Helpers>, live: bool }
impl Drop for Value<'_, '_> { fn drop(&mut self) {
    if self.live { self.helpers.borrow_mut().value_drop(&self.words); }
}}
struct Iter<'a, 'h> { capacity: u64, pointer: u64, cursor: u64, end: u64, helpers: &'a RefCell<&'h mut dyn Helpers> }
impl Drop for Iter<'_, '_> { fn drop(&mut self) {
    self.helpers.borrow_mut().iterator_drop(self.capacity, self.pointer, self.cursor, self.end);
}}
// Descriptors are synthetic integer handles; no pointer is dereferenced or freed.
// Entries supply exactly the valid readable buckets promised by the caller.
#[unsafe(no_mangle)]
#[inline(never)]
pub fn decode_map(out: &mut [u64; 22], entries: &[Entry], capacity: u64,
                  pointer: u64, control: u64, mask: u64, h: &mut dyn Helpers) {
    if mask != 0 {
        if mask == u64::MAX { h.overflow(0); }
        if mask > u64::MAX - 17 { h.overflow(1); }
        let offset = mask.wrapping_mul(8).wrapping_add(23) & !15;
        let size = mask.wrapping_add(offset).wrapping_add(17);
        if size != 0 { h.release(control.wrapping_sub(offset), size, if size < 16 { 4 } else { 0 }); }
    }
    let helpers = RefCell::new(h);
    let mut iter = Iter { capacity, pointer, cursor: pointer,
        end: pointer.wrapping_add((entries.len() as u64).wrapping_mul(104)), helpers: &helpers };
    let first = entries.first().copied();
    if first.is_some() { iter.cursor = iter.cursor.wrapping_add(104); }
    let Some(first) = first.filter(|e| e.key[0] != NONE) else {
        let err = helpers.borrow_mut().invalid_map();
        out[1] = err; out[0] = 7;
        return;
    };
    // Declared key before value: unwinding releases the value before its key.
    let mut key = Key { words: first.key, helpers: &helpers, live: true };
    let mut value = Value { words: first.value, helpers: &helpers, live: true };
    let second = entries.get(1).copied();
    if second.is_some() { iter.cursor = iter.cursor.wrapping_add(104); }
    if let Some(second) = second.filter(|e| e.key[0] != NONE) {
        // The native deallocator is assumed non-unwinding. The second value
        // drop can unwind; it is already consumed when its helper is entered.
        if second.key[0] != 0 { helpers.borrow_mut().release(second.key[1], second.key[0], 0); }
        helpers.borrow_mut().value_drop(&second.value);
        let err = helpers.borrow_mut().invalid_map();
        out[1] = err; out[0] = 7;
        drop(value);
        drop(key);
    } else {
        key.live = false; value.live = false;
        helpers.borrow_mut().visit(out, first);
    }
}
#[derive(Default)]
struct Mock { events: Vec<String>, fail: String }
impl Mock {
    fn event(&mut self, s: String) { let fail = self.fail == s; self.events.push(s); if fail { panic!("injected helper unwind"); } }
}
impl Helpers for Mock {
    fn release(&mut self,p:u64,s:u64,f:u64) { self.event(format!("free:{p}:{s}:{f}")); }
    fn value_drop(&mut self,v:&[u64;9]) { self.event(format!("value:{}",v[0])); }
    fn iterator_drop(&mut self,c:u64,p:u64,q:u64,e:u64) { self.event(format!("iter:{c}:{p}:{q}:{e}")); }
    fn invalid_map(&mut self)->u64 { self.event("invalid:11".into()); 0xeeee }
    fn visit(&mut self,o:&mut[u64;22],e:Entry) {
        self.event(format!("visit:{}:{}:{}:{}", e.key[0],e.key[1],e.key[2],e.value[0]));
        for (i,w) in o.iter_mut().enumerate() { *w = e.value[i%9] ^ (i as u64); }
    }
    fn overflow(&mut self,l:u8)->! { self.event(format!("overflow:{l}")); panic!("layout overflow") }
}
fn execute(n:usize,k0:u64,k1:u64,mask:u64,pointer:u64,fail:&str)->(bool,[u64;22],Vec<String>) {
    let entries: Vec<_> = (0..n).map(|i| Entry { key: [if i==0{k0}else{k1},0x1000+i as u64*256,3], value:[100+i as u64;9] }).collect();
    let mut out=[0x5a5a5a5a5a5a5a5a;22]; let mut m=Mock { events:vec![],fail:fail.into() };
    let ok=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||decode_map(&mut out,&entries,8,pointer,0x10000,mask,&mut m))).is_ok();
    (ok,out,m.events)
}
fn main() {
    std::panic::set_hook(Box::new(|_|{}));
    for line in io::stdin().lock().lines() {
        let line=line.unwrap();let v:Vec<_>=line.split_whitespace().collect();
        let (ok,out,events)=execute(v[0].parse().unwrap(),v[1].parse().unwrap(),v[2].parse().unwrap(),v[3].parse().unwrap(),v[4].parse().unwrap(),if v[5]=="-"{""}else{v[5]});
        println!("{}|{}|{}",ok as u8,out.iter().map(u64::to_string).collect::<Vec<_>>().join(","),events.join(","));
    }
}
#[cfg(test)] mod tests {
    use super::*;
    #[test] fn second_sentinel_is_consumed_but_not_destroyed() {
        let (ok,_,e)=execute(3,5,NONE,0,1024,"");assert!(ok);
        assert_eq!(e,vec!["visit:5:4096:3:100","iter:8:1024:1232:1336"]);
    }
    #[test] fn error_preserves_tail_and_orders_drops() {
        let (ok,o,e)=execute(3,5,6,0,1024,"");assert!(ok);assert_eq!(&o[..2],&[7,0xeeee]);assert!(o[2..].iter().all(|&x|x==0x5a5a5a5a5a5a5a5a));
        assert_eq!(e,vec!["free:4352:6:0","value:101","invalid:11","value:100","free:4096:5:0","iter:8:1024:1232:1336"]);
    }
    #[test] fn error_constructor_unwind_releases_first_and_iterator() {
        let (ok,_,e)=execute(2,5,0,0,1024,"invalid:11");assert!(!ok);
        assert_eq!(e,vec!["value:101","invalid:11","value:100","free:4096:5:0","iter:8:1024:1232:1232"]);
    }
    #[test] fn first_drop_unwind_still_releases_key() {
        let (ok,_,e)=execute(2,5,0,0,1024,"value:100");assert!(!ok);
        assert_eq!(e,vec!["value:101","invalid:11","value:100","free:4096:5:0","iter:8:1024:1232:1232"]);
    }
    #[test] fn visitor_unwind_transfers_first_ownership() {
        let (ok,_,e)=execute(1,5,0,0,1024,"visit:5:4096:3:100");assert!(!ok);
        assert_eq!(e,vec!["visit:5:4096:3:100","iter:8:1024:1128:1128"]);
    }
    #[test] fn layout_overflow_precedes_iterator_ownership() {
        for (mask,site) in [(u64::MAX,0),(u64::MAX-1,1)] {
            let (ok,o,e)=execute(1,5,0,mask,1024,"");assert!(!ok);assert_eq!(e,vec![format!("overflow:{site}")]);assert_eq!(o,[0x5a5a5a5a5a5a5a5a;22]);
        }
    }
}

use node115_bridge_request_abi::{normalization::Token, word_layout::WordLayout};
use std::io::stdin;

fn parse(it: &mut impl Iterator<Item = u64>) -> Token {
    let tag = it.next().unwrap() as u8;
    let byte_len = it.next().unwrap();
    let children = (0..it.next().unwrap()).map(|_| parse(it)).collect();
    Token {
        tag,
        byte_len,
        children,
    }
}
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};

struct Monitor;
#[global_allocator]
static MONITOR: Monitor = Monitor;
static ACTIVE: AtomicBool = AtomicBool::new(false);
static N: AtomicUsize = AtomicUsize::new(0);
static PTR: [AtomicUsize; 128] = [const { AtomicUsize::new(0) }; 128];
static SIZE: [AtomicUsize; 128] = [const { AtomicUsize::new(0) }; 128];

// SAFETY: forward every allocation unchanged to System with the original
// layout. The single-threaded probe records only integers without allocating.
unsafe impl GlobalAlloc for Monitor {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        System.alloc(layout)
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ACTIVE.load(SeqCst) {
            let i = N.fetch_add(1, SeqCst);
            if i < PTR.len() {
                PTR[i].store(ptr as usize, SeqCst);
                SIZE[i].store(layout.size(), SeqCst);
            }
        }
        System.dealloc(ptr, layout)
    }
}

fn index(tree: &[WordLayout], ids: &mut Vec<usize>) {
    use WordLayout::*;
    if !tree.is_empty() {
        ids.push(tree.as_ptr() as usize);
    }
    for node in tree {
        if let StaticGroup(c) | DynamicGroup(c) | Array(c) = node {
            index(c, ids);
        }
    }
}

fn main() {
    for line in stdin().lines() {
        let line = line.unwrap();
        let mut it = line.split_whitespace().map(|x| x.parse().unwrap());
        let tree: Vec<_> = (0..it.next().unwrap() as usize)
            .map(|_| parse(&mut it).layout().unwrap())
            .collect();
        assert_eq!(it.next(), None);
        let mut ids = vec![];
        index(&tree, &mut ids);
        N.store(0, SeqCst);
        ACTIVE.store(true, SeqCst);
        drop(tree);
        ACTIVE.store(false, SeqCst);
        assert_eq!(N.load(SeqCst), ids.len());
        for i in 0..ids.len() {
            let id = ids.iter().position(|p| *p == PTR[i].load(SeqCst)).unwrap();
            print!(" {id}/{}", SIZE[i].load(SeqCst));
        }
        println!();
    }
}

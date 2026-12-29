// Inferred projections for the token operations at 0x2a88380.
#[cfg(test)]
mod tests;
use std::collections::VecDeque;
#[cfg(test)]
use tests::check_sub;

type Address = [u8; 20];

#[repr(u16)]
#[derive(Debug)]
pub enum Error {
    Opaque([u128; 6]) = 0,
    Last = 0x1a1,
}

mod destructor {
    use super::*;
    #[cfg(not(test))]
    fn opaque_drop(_: &mut Error) {}
    impl Drop for Error {
        #[inline(never)]
        fn drop(&mut self) {
            #[cfg(test)]
            tests::record_drop(self);
            #[cfg(not(test))]
            std::hint::black_box(opaque_drop as fn(&mut Error))(self);
        }
    }
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct TokenMeta([u64; 22]);

type Rows = VecDeque<(u64, TokenMeta)>;

// Project just the fields read by the outlined search. Leaves in this
// model also reserve edge slots, which are only used above height zero.
#[repr(C)]
pub struct Node {
    parent: usize,
    values: [TokenMeta; 11],
    keys: [u64; 11],
    parent_index: u16,
    len: u16,
    edges: [Option<Box<Node>>; 12],
}

#[repr(C)]
pub struct Tree {
    root: Option<Box<Node>>,
    height: usize,
    len: usize,
}

pub enum Map {
    Small(Rows),
    Tree(Tree),
}

#[repr(C)]
pub struct SubState {
    data: [u8; 0x58],
    tokens: Map,
    other: [u8; 0x30],
}

#[repr(C)]
pub struct Exchange {
    pad: [u8; 0x670],
    sub: SubState,
}

pub mod external_callees {
    use super::*;

    // The caller consumes only the tag. Preserve the node, height and
    // key/edge index in the three remaining words.
    pub type Handle<'a> = (&'a Node, usize, usize);
    pub enum SearchResult<'a> {
        Found(Handle<'a>),
        Missing(Handle<'a>),
    }

    #[inline(never)]
    #[no_mangle]
    pub fn search_tree<'a>(mut node: &'a Node, mut height: usize, key: &u64) -> SearchResult<'a> {
        loop {
            let keys = &node.keys[..usize::from(node.len)];
            let index = keys.iter().position(|k| k >= key).unwrap_or(keys.len());
            let handle = (node, height, index);
            if keys.get(index) == Some(key) {
                return SearchResult::Found(handle);
            }
            if height == 0 {
                return SearchResult::Missing(handle);
            }
            node = node.edges[index].as_deref().expect("internal edge");
            height -= 1;
        }
    }

    #[inline(never)]
    #[no_mangle]
    pub fn search_rows(rows: &Rows, key: &u64) -> Result<usize, usize> {
        rows.binary_search_by_key(key, |row| row.0)
    }

    #[inline(never)]
    #[no_mangle]
    pub fn step_one(
        ex: &mut Exchange,
        user: Address,
        token: u64,
        arg4: u64,
        arg5: u64,
        opt: Option<u64>,
        extra: u64,
    ) -> Result<u64, Error> {
        #[cfg(test)]
        {
            tests::step_one(ex, user, token, arg4, arg5, opt, extra)
        }
        #[cfg(not(test))]
        {
            std::hint::black_box((ex, user, token, arg4, arg5, opt, extra));
            Ok(0)
        }
    }

    #[inline(never)]
    #[no_mangle]
    pub fn step_two(
        ex: &mut Exchange,
        user: &mut Address,
        token: u64,
        side: u32,
        opt: Option<u64>,
        a: u8,
        b: u8,
    ) -> Result<u64, Error> {
        #[cfg(test)]
        {
            tests::step_two(ex, user, token, side, opt, a, b)
        }
        #[cfg(not(test))]
        {
            user[0] ^= 1;
            std::hint::black_box((ex, user, token, side, opt, a, b));
            Ok(0)
        }
    }
}

#[cfg(not(test))]
extern "Rust" {
    fn check_sub(sub: &mut SubState, user: Address, token: u64, mode: u32) -> bool;
}

mod target_mod {
    use super::*;

    #[no_mangle]
    pub fn target_fn(ex: &mut Exchange, mut user: Address, token: u64, arg4: u64, arg5: u64) {
        if let Err(e) = external_callees::step_one(ex, user, token, arg4, arg5, None, 0) {
            drop(e);
        }
        let found = {
            let key = token;
            match &ex.sub.tokens {
                Map::Small(rows) => external_callees::search_rows(rows, &key).is_ok(),
                Map::Tree(tree) => match tree.root.as_deref() {
                    Some(root) => matches!(
                        external_callees::search_tree(root, tree.height, &key),
                        external_callees::SearchResult::Found(_)
                    ),
                    None => false,
                },
            }
        };
        if !found {
            return;
        }
        for side in [2, 1] {
            // SAFETY: the live substate is exclusively borrowed for this call.
            if side == 1 && !unsafe { check_sub(&mut ex.sub, user, token, 1) } {
                return;
            }
            // Preserve the address for the predicate and final operation.
            // The first copy moves the four-byte tail before the prefix.
            let mut first;
            let address = if side == 2 {
                first = [0; 20];
                first[16..].copy_from_slice(&user[16..]);
                first[..16].copy_from_slice(&user[..16]);
                &mut first
            } else {
                &mut user
            };
            if let Err(e) = external_callees::step_two(ex, address, token, side, None, 2, 3) {
                drop(e);
            }
        }
    }
}

fn main() {}

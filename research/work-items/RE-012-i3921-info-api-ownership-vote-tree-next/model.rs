// Independently authored from node #115 static observations. MIT.
#[repr(C)]
pub struct Node {
    pub values: [[u8; 128]; 11],
    pub keys: [[u8; 176]; 11],
    pub parent: *mut Node,
    pub parent_index: u16,
    pub len: u16,
    pub padding: u32,
    pub children: [*mut Node; 12],
}
#[repr(C)]
pub struct Cursor(pub [usize; 9]);

/// Valid-tree cursor contract: live allocations, correct parents, indices and
/// remaining count. Only an empty result's first word is meaningful in the target ABI.
#[unsafe(no_mangle)]
pub unsafe fn vote_tree_next(cursor: &mut Cursor) -> (*const [u8;176], *const [u8;128]) {
    if cursor.0[8] == 0 { return (std::ptr::null(), std::ptr::null()); }
    cursor.0[8] -= 1;
    assert_eq!(cursor.0[0] as u32, 1, "non-tree cursor");
    unsafe {
        let mut node = cursor.0[1] as *mut Node;
        let mut height = cursor.0[2];
        let mut index = cursor.0[3];
        if node.is_null() {
            node = height as *mut Node;
            for _ in 0..index { node = (*node).children[0]; }
            cursor.0[0] = 1;
            cursor.0[1] = node as usize;
            cursor.0[2] = 0;
            cursor.0[3] = 0;
            height = 0;
            index = 0;
        }
        while index >= (*node).len as usize {
            let parent = (*node).parent;
            assert!(!parent.is_null(), "remaining count exceeds tree");
            height += 1;
            index = (*node).parent_index as usize;
            node = parent;
        }
        let result = (std::ptr::addr_of!((*node).keys[index]), std::ptr::addr_of!((*node).values[index]));
        let (next_node, next_index) = if height == 0 {
            (node, index + 1)
        } else {
            let mut child = (*node).children[index + 1];
            for _ in 1..height { child = (*child).children[0]; }
            (child, 0)
        };
        cursor.0[1] = next_node as usize;
        cursor.0[2] = 0;
        cursor.0[3] = next_index;
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn node(n:usize) -> Box<Node> {
        Box::new(Node {values:[[0;128];11],keys:[[0;176];11],parent:std::ptr::null_mut(),parent_index:0,len:n as u16,padding:0,children:[std::ptr::null_mut();12]})
    }
    // Independent recursive traversal, no cursor transitions reused.
    unsafe fn oracle(n:*mut Node,h:usize,out:&mut Vec<(*const [u8;176],*const [u8;128])>) {
        unsafe { for i in 0..=(*n).len as usize {
            if h>0 { oracle((*n).children[i],h-1,out); }
            if i<(*n).len as usize {out.push((std::ptr::addr_of!((*n).keys[i]),std::ptr::addr_of!((*n).values[i])));}
        }}
    }
    unsafe fn exercise(root:*mut Node,height:usize) {
        unsafe {
            let mut expected=vec![];oracle(root,height,&mut expected);
            let mut c=Cursor([1,0,root as usize,height,0xdead,0xbeef,0x1234,0x5678,expected.len()]);
            for (i,want) in expected.iter().enumerate() {
                assert_eq!(vote_tree_next(&mut c),*want);
                assert_eq!(c.0[8],expected.len()-i-1);
                assert_eq!(&c.0[4..8],&[0xdead,0xbeef,0x1234,0x5678]);
                assert_eq!(c.0[2],0);
            }
            let before=c.0;assert!(vote_tree_next(&mut c).0.is_null());assert_eq!(before,c.0);
        }
    }
    #[test] fn layout_and_empty() {
        assert_eq!(std::mem::offset_of!(Node,keys),0x580);
        assert_eq!(std::mem::offset_of!(Node,parent),0xd10);
        assert_eq!(std::mem::offset_of!(Node,parent_index),0xd18);
        assert_eq!(std::mem::offset_of!(Node,len),0xd1a);
        assert_eq!(std::mem::offset_of!(Node,children),0xd20);
        let mut c=Cursor([usize::MAX;9]);c.0[8]=0;let before=c.0;
        assert!(unsafe {vote_tree_next(&mut c)}.0.is_null());assert_eq!(before,c.0);
    }
    #[test] fn leaf_boundaries_and_lazy_depth() {
        for depth in 0..=17 {for len in 0..=11 {
            let mut arena=vec![node(len)];
            for _ in 0..depth {
                let mut parent=node(0);let child=&mut **arena.last_mut().unwrap() as *mut Node;
                parent.children[0]=child;unsafe {(*child).parent=&mut *parent;}
                arena.push(parent);
            }
            unsafe {exercise(&mut **arena.last_mut().unwrap(),depth);}
        }}
    }
    fn tree(h:usize,n:usize,arena:&mut Vec<Box<Node>>) -> *mut Node {
        let mut b=node(n);let p=&mut *b as *mut Node;
        if h>0 {for i in 0..=n {let c=tree(h-1,n,arena); b.children[i]=c;unsafe {(*c).parent=p;(*c).parent_index=i as u16;}}}
        arena.push(b);p
    }
    #[test] fn ascent_right_descent_and_untouched_payload() {
        for h in 1..=3 {for n in 1..=3 {
            let mut arena=vec![];let root=tree(h,n,&mut arena);
            for (i,b) in arena.iter_mut().enumerate() {for j in 0..11 {b.keys[j].fill((i*11+j) as u8);b.values[j].fill((i*7+j) as u8);}}
            let snapshot:Vec<_>=arena.iter().map(|b|(b.keys,b.values,b.len,b.parent_index,b.parent,b.children)).collect();
            unsafe {exercise(root,h);}
            for (b,s) in arena.iter().zip(snapshot) {assert_eq!((b.keys,b.values,b.len,b.parent_index,b.parent,b.children),s);}
        }}
    }
    #[test] fn deep_ascent_and_right_descent() {
        // Sparse structural fixtures isolate both eight-hop unrolled loops.
        for depth in 1..=17 {
            let mut root=node(1);let rp=&mut *root as *mut Node;
            let mut arena=vec![];
            for side in 0..2 {
                let mut chain=vec![node(2)];
                for _ in 1..depth {
                    let mut parent=node(0);let cp=&mut **chain.last_mut().unwrap() as *mut Node;
                    parent.children[0]=cp;unsafe {(*cp).parent=&mut *parent;}
                    chain.push(parent);
                }
                let cp=&mut **chain.last_mut().unwrap() as *mut Node;
                unsafe {(*cp).parent=rp;(*cp).parent_index=side as u16;}
                root.children[side]=cp;arena.extend(chain);
            }
            unsafe {exercise(rp,depth);}
        }
    }
    #[test] fn active_frontier_and_low_word_tag() {
        for h in 0..=3 {for n in 1..=3 {
            let mut arena=vec![];let root=tree(h,n,&mut arena);
            let mut all=vec![];unsafe {oracle(root,h,&mut all);}
            let first=unsafe {std::ptr::addr_of!((*root).keys[0])};
            let start=all.iter().position(|p|p.0==first).unwrap();
            let tag=0x1234567800000001usize;
            let mut c=Cursor([tag,root as usize,h,0,4,5,6,7,all.len()-start]);
            for expected in &all[start..] {
                assert_eq!(unsafe {vote_tree_next(&mut c)},*expected);
                assert_eq!(c.0[2],0);assert_eq!(c.0[0],tag);assert_eq!(&c.0[4..8],&[4,5,6,7]);
            }
            assert_eq!(c.0[8],0);
            assert!(unsafe {vote_tree_next(&mut c)}.0.is_null());
        }}
    }
    #[test] fn invalid_tag_and_exhaustion_are_not_success() {
        let mut c=Cursor([0;9]);c.0[8]=1;
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(||unsafe {vote_tree_next(&mut c)})).is_err());
        assert_eq!(c.0[8],0);
        let mut b=node(0);let mut c=Cursor([1,&mut *b as *mut Node as usize,0,0,0,0,0,0,1]);
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(||unsafe {vote_tree_next(&mut c)})).is_err());
        assert_eq!(c.0[8],0);
    }
}

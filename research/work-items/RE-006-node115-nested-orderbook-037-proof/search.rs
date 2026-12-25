#[repr(C)]
struct Branch {
    leaf: Leaf,
    children: [core::ptr::NonNull<Leaf>; 12],
}
/// # Safety
/// Requires fully initialized probe nodes, len <= 11 and valid
/// child pointers down to the supplied height. Only used in the probe.
#[inline(never)]
pub unsafe fn search_tree(
    mut root: core::ptr::NonNull<Leaf>,
    mut height: usize,
    key: &u64,
) -> Search {
    loop {
        let n = root.as_ref();
        let keys = core::slice::from_raw_parts(n.keys.as_ptr(), n.len as usize);
        let mut idx = keys.len();
        for (i, other) in keys.iter().enumerate() {
            match key.cmp(other) {
                core::cmp::Ordering::Greater => continue,
                core::cmp::Ordering::Equal => {
                    return Search::Found(Handle {
                        node: root,
                        height,
                        idx: i,
                    })
                }
                core::cmp::Ordering::Less => {
                    idx = i;
                    break;
                }
            }
        }
        if height == 0 {
            return Search::GoDown(Handle {
                node: root,
                height,
                idx,
            });
        }
        root = *(*root.cast::<Branch>().as_ptr()).children.as_ptr().add(idx);
        height -= 1;
    }
}

use core::ptr::NonNull;
type Link = NonNull<Node>;

#[repr(C)]
struct Node {
    parent: Option<Link>,
    keys: [u64; 11],
    entries: [[u64; 9]; 11],
    slot: u16,
    len: u16,
}

#[repr(C)]
struct Branch {
    node: Node,
    children: [Link; 12],
}

#[repr(C)]
pub struct Root {
    node: Link,
    height: usize,
}

unsafe fn count(root: &Root) -> usize {
    unsafe {
        let mut current = root.node;
        let mut level = root.height;
        let mut total = (*current.as_ptr()).len as usize;
        if level == 0 {
            return total;
        }
        let mut index = 0;
        loop {
            let mut parent = current;
            current = (*parent.cast::<Branch>().as_ptr())
                .children
                .as_ptr()
                .add(index)
                .read();
            total = total.wrapping_add((*current.as_ptr()).len as usize);
            level -= 1;
            if level != 0 {
                index = 0;
                continue;
            }
            level = 1;
            while index >= (*parent.as_ptr()).len as usize {
                let Some(up) = (*parent.as_ptr()).parent else {
                    return total;
                };
                level += 1;
                index = (*parent.as_ptr()).slot as usize;
                parent = up;
            }
            index += 1;
            current = parent;
        }
    }
}

/// # Safety
/// Both roots must describe live immutable trees of the stated heights.
/// Each branch has len+1 initialized children, len <= 11, consistent
/// parent and slot links, and null parent only at the root.
#[unsafe(no_mangle)]
pub unsafe fn partition(n: usize, old: &Root, new: &Root) -> (usize, usize) {
    if old.height < new.height {
        let left = unsafe { count(old) };
        (left, n.wrapping_sub(left))
    } else {
        let right = unsafe { count(new) };
        (n.wrapping_sub(right), right)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(height: usize, width: usize) -> (Vec<Branch>, Root, usize) {
        let levels = (0..=height)
            .map(|i| (width + 1).pow(i as u32))
            .sum::<usize>();
        let mut storage: Vec<_> = (0..levels)
            .map(|_| Branch {
                node: Node {
                    parent: None,
                    keys: [0; 11],
                    entries: [[0; 9]; 11],
                    slot: 0,
                    len: width as u16,
                },
                children: [Link::dangling(); 12],
            })
            .collect();
        let first = NonNull::new(storage.as_mut_ptr()).unwrap();
        // Breadth-first indices, one stable allocation. The child pointer
        // retains provenance for its whole branch, including the edge array.
        for i in 1..levels {
            let (parent, slot) = ((i - 1) / (width + 1), (i - 1) % (width + 1));
            unsafe {
                let p = first.add(parent);
                let child = first.add(i);
                (*child.as_ptr()).node.parent = Some(p.cast());
                (*child.as_ptr()).node.slot = slot as u16;
                (*p.as_ptr()).children[slot] = child.cast();
            }
        }
        (
            storage,
            Root {
                node: first.cast(),
                height,
            },
            levels * width,
        )
    }

    #[test]
    fn choose_shorter_ties_right() {
        assert_eq!(core::mem::offset_of!(Node, len), 0x37a);
        assert_eq!(core::mem::offset_of!(Branch, children), 0x380);
        let trees: Vec<_> = (0..=3)
            .flat_map(|h| [1, 5, 11].map(|w| tree(h, w)))
            .collect();
        for (_, a, x) in &trees {
            for (_, b, y) in &trees {
                // Inconsistent totals expose which side was actually walked.
                for n in [0, x + y, x + y + 1, usize::MAX] {
                    let expected = if a.height < b.height {
                        (*x, n.wrapping_sub(*x))
                    } else {
                        (n.wrapping_sub(*y), *y)
                    };
                    assert_eq!(unsafe { partition(n, a, b) }, expected);
                }
            }
        }
    }
}

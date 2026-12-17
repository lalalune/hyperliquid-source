// Independently authored MIT reconstruction; original ELF VA 0x3ebf5a0.
// Native pointers require live, uniquely owned, correctly allocated objects.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct List {
    pub head: *mut Node,
    pub tail: *mut Node,
    pub len: usize,
}
#[repr(C)]
pub struct Node {
    pub capacity: usize,
    pub rows: *mut [usize; 13],
    pub len: usize,
    pub next: *mut Node,
    pub prev: *mut Node,
}
#[repr(C)]
pub struct Folder {
    pub capacity: usize,
    pub rows: *mut [usize; 13],
    pub len: usize,
    pub op: usize,
    pub extra: usize,
}
#[repr(C)]
pub struct Splitter {
    pub budget: usize,
    pub minimum: usize,
}
#[repr(C)]
pub struct Jobs {
    pub total: *const usize,
    pub right_offset: *const usize,
    pub right_budget: *const Splitter,
    pub right_rows: *mut [u8; 152],
    pub right_len: usize,
    pub right_op: usize,
    pub right_extra: usize,
    pub left_len_ref: *const usize,
    pub left_budget: *const Splitter,
    pub left_rows: *mut [u8; 152],
    pub left_len: usize,
    pub left_op: usize,
    pub left_extra: usize,
}
#[repr(C)]
pub struct Pair {
    pub left: List,
    pub right: List,
}
extern "Rust" {
    fn funding_map(rows: *mut [u8; 152], len: usize, folder: Folder) -> Folder;
    fn funding_finish(folder: Folder) -> List;
    fn funding_join(jobs: &Jobs) -> Pair;
    fn funding_tls(index: usize) -> *const *const u8;
    fn funding_registry() -> *const *const u8;
    fn funding_release(ptr: *mut u8, bytes: usize, align_hint: usize);
    fn funding_split_panic() -> !;
}
unsafe fn discard(mut node: *mut Node) {
    while !node.is_null() {
        let next = (*node).next;
        if !next.is_null() {
            (*next).prev = core::ptr::null_mut();
        }
        for i in 0..(*node).len {
            let row = &*(*node).rows.add(i);
            if row[3] != 0 {
                funding_release(row[4] as *mut u8, row[3].wrapping_mul(72), 0);
            }
        }
        if (*node).capacity != 0 {
            funding_release((*node).rows.cast(), (*node).capacity.wrapping_mul(104), 0);
        }
        funding_release(node.cast(), 40, 0);
        node = next;
    }
}
/// Complete selected bridge, with native helper contracts left external.
/// The scheduler must finish both jobs before returning the two owned lists.
/// `total` is independent of the producer length just as at the native boundary.
#[no_mangle]
#[inline(never)]
pub unsafe fn funding_bridge(
    total: usize,
    migrated: bool,
    budget: usize,
    minimum: usize,
    rows: *mut [u8; 152],
    len: usize,
    op: usize,
    extra: usize,
) -> List {
    let half = total / 2;
    if half < minimum || (!migrated && budget == 0) {
        let folder = Folder {
            capacity: 0,
            rows: core::ptr::without_provenance_mut(8),
            len: 0,
            op,
            extra,
        };
        let mapped = funding_map(rows, len, folder);
        // The original keeps its own two trailing words after mapping.
        return funding_finish(Folder {
            op,
            extra,
            ..mapped
        });
    }
    let next_budget = if migrated {
        let worker = *funding_tls(0);
        let registry_slot = if worker.is_null() {
            funding_registry()
        } else {
            worker.add(0x110).cast::<*const u8>()
        };
        let workers = (*registry_slot).add(0x208).cast::<usize>().read();
        (budget / 2).max(workers)
    } else {
        budget / 2
    };
    let Some(right_len) = len.checked_sub(half) else {
        funding_split_panic()
    };
    let splitter = Splitter {
        budget: next_budget,
        minimum,
    };
    let jobs = Jobs {
        total: &total,
        right_offset: &half,
        right_budget: &splitter,
        right_rows: rows.add(half),
        right_len,
        right_op: op,
        right_extra: extra,
        left_len_ref: &half,
        left_budget: &splitter,
        left_rows: rows,
        left_len: half,
        left_op: op,
        left_extra: extra,
    };
    let Pair { mut left, right } = funding_join(&jobs);
    if left.tail.is_null() {
        discard(left.head);
        return right;
    }
    if !right.head.is_null() {
        (*left.tail).next = right.head;
        (*right.head).prev = left.tail;
        left.tail = right.tail;
        left.len = left.len.wrapping_add(right.len);
    }
    left
}

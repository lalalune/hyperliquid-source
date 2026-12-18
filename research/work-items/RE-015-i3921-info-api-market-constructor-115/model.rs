#![crate_type="lib"]
#[repr(C)]
struct Rows {
    tail_present: usize,
    tail_start: usize,
    tail_end: usize,
    tail: (u8,u64),
    first: *const (u8,u64),
    end: *const (u8,u64),
}
#[inline(never)]
fn collect(rows: &mut Rows) -> Vec<(u8,f64)> {
    let mut out = Vec::new();
    while rows.first != rows.end {
        let (key,value) = unsafe { *rows.first };
        rows.first = unsafe {rows.first.add(1)};
        out.push((key,value as f64/1_000_000.0));
    }
    if rows.tail_present != 0 && rows.tail_start < rows.tail_end {
        rows.tail_start += 1;
        out.push((rows.tail.0,rows.tail.1 as f64/1_000_000.0));
    }
    out
}
#[no_mangle]
pub fn market() -> Vec<(u8,f64)> {
    static HEAD: [(u8,u64);3] = [(25,30_000_000_000_000),(20,5_000_000_000_000),(10,2_000_000_000_000)];
    collect(&mut Rows {tail_present:1, tail_start:0, tail_end:1, tail:(1,500_000_000_000), first: HEAD.as_ptr(), end: unsafe{HEAD.as_ptr().add(3)}})
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn response() { assert_eq!(market(), vec![(25,30_000_000.0),(20,5_000_000.0),(10,2_000_000.0),(1,500_000.0)]); }
    #[test]
    fn exhausted_and_absent_tail() {
        let head = [(7,1_000_000)];
        let mut rows = Rows {tail_present:0,tail_start:0,tail_end:1,tail:(1,500_000_000_000),first:head.as_ptr(),end:unsafe{head.as_ptr().add(1)}};
        assert_eq!(collect(&mut rows), vec![(7,1.0)]);
        assert!(collect(&mut rows).is_empty());
        rows.tail_present=1;
        assert_eq!(collect(&mut rows),vec![(1,500_000.0)]);
        assert!(collect(&mut rows).is_empty());
    }
    #[test]
    fn layout() {
        assert_eq!(std::mem::size_of::<Rows>(),56);
        assert_eq!(std::mem::offset_of!(Rows,tail),24);
        assert_eq!(std::mem::offset_of!(Rows,first),40);
        assert_eq!(std::mem::offset_of!(Rows,end),48);
    }
}

// Independently authored from #115 static observations. MIT.
// Memory validity, collection layout and non-overflow are caller preconditions.
unsafe fn word(p: usize, offset: usize) -> usize {
    unsafe { ((p + offset) as *const usize).read_unaligned() }
}
unsafe fn tree(mut root: usize, mut height: usize, len: usize, child: usize, value: usize) -> Option<usize> {
    if root == 0 { return None; }
    loop {
        if unsafe { ((root + len) as *const u16).read_unaligned() } != 0 { return Some(root + value); }
        if height == 0 { return None; }
        height -= 1;
        root = unsafe { word(root, child) };
    }
}
// First physical wrap boundary if present; otherwise final logical element.
fn pivot(cap: usize, head: usize, len: usize) -> Option<usize> {
    if len == 0 { return None; }
    let distance = cap - head;
    let logical = if distance < len { distance } else { len - 1 };
    Some((head + logical) % cap)
}
unsafe fn select(p: usize, stride: usize, len: usize, child: usize, value: usize) -> Option<usize> {
    let cap = unsafe { word(p, 0) };
    if cap == 1usize << 63 {
        unsafe { tree(word(p, 8), word(p, 16), len, child, value) }
    } else {
        pivot(cap, unsafe { word(p, 16) }, unsafe { word(p, 24) })
            .map(|index| unsafe { word(p, 8) } + index * stride)
    }
}
unsafe extern "C" { fn collect_rows(out: *mut usize, iterator: *const usize); }
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nested_selector(out: *mut usize, row: *const u8) -> *mut usize {
    let Some(middle) = (unsafe { select(row as usize + 24, 40, 0x1c2, 0x1c8, 8) }) else {
        unsafe { out.write(0); } return out;
    };
    let Some(inner) = (unsafe { select(middle, 64, 0x2ca, 0x2d0, 0) }) else {
        unsafe { out.write(0); } return out;
    };
    let cap = unsafe { word(inner, 0) };
    let base = unsafe { word(inner, 8) };
    let index = unsafe { word(inner, 16) };
    let iterator = if cap == 1usize << 63 {
        let tag = usize::from(base != 0);
        let count = if base != 0 { unsafe { word(inner, 24) } } else { 0 };
        [tag, 0, base, index, tag, 0, base, index, count]
    } else {
        let count = unsafe { word(inner, 24) };
        let (start, end, tail) = if count == 0 { (0, 0, 0) } else {
            let start = if index >= cap { index - cap } else { index };
            let available = cap - start;
            if count > available { (start, cap, count - available) } else { (start, start + count, 0) }
        };
        [2, base + start * 20, base + end * 20, base, base + tail * 20,
         0, base + end * 20, base, tail]
    };
    unsafe { collect_rows(out.add(1), iterator.as_ptr()); out.write(1); }
    out
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    static CAPTURE: Mutex<Option<[usize; 9]>> = Mutex::new(None);
    #[unsafe(no_mangle)]
    unsafe extern "C" fn collect_rows(out: *mut usize, iterator: *const usize) {
        *CAPTURE.lock().unwrap() = Some(unsafe { (iterator as *const [usize; 9]).read() });
        unsafe { out.write(17); out.add(1).write(23); out.add(2).write(31); }
    }
    fn invoke(row: &[usize]) -> ([usize; 4], Option<[usize; 9]>) {
        *CAPTURE.lock().unwrap() = None;
        let mut out = [99; 4];
        let address = out.as_mut_ptr();
        assert_eq!(unsafe { nested_selector(address, row.as_ptr().cast()) }, address);
        (out, CAPTURE.lock().unwrap().take())
    }
    fn store_half(node: &mut [usize], offset: usize, value: u16) {
        unsafe { (node.as_mut_ptr().cast::<u8>().add(offset).cast::<u16>()).write_unaligned(value); }
    }
    #[test]
    fn pivot_exhaustive() {
        for cap in 1..65 { for head in 0..cap { for count in 0..=cap {
            let logical: Vec<_> = (0..count).map(|n| (head+n)%cap).collect();
            let oracle = logical.iter().copied().find(|i| *i == 0 && head != 0).or_else(|| logical.last().copied());
            assert_eq!(pivot(cap,head,count),oracle,"{cap}/{head}/{count}");
        } } }
        assert_eq!(pivot(0,0,0),None);
    }
    #[test]
    fn selector_layout_and_ownership() {
        // All tree/ring combinations; empty tree nodes descend only while height permits.
        for outer_tree in [false,true] { for middle_tree in [false,true] {
            for inner_tree in [false,true] { for empty in [false,true] { for depth in 0..4 {
                let payload = [0xabcdefusize; 64];
                let base = payload.as_ptr() as usize;
                let inner = if inner_tree { [1usize<<63,if empty {0} else {base},3,if empty {0} else {7},0,0,0,0] }
                    else { [16,base,13,if empty {0} else {7},0,0,0,0] };
                let mut middle_nodes: Vec<Box<[usize; 100]>> = (0..=depth).map(|_| Box::new([0;100])).collect();
                middle_nodes[depth][..8].copy_from_slice(&inner);
                store_half(&mut middle_nodes[depth][..],0x2ca,1);
                for k in (0..depth).rev() { middle_nodes[k][0x2d0/8]=middle_nodes[k+1].as_ptr() as usize; }
                let mut ring_middle = [0usize; 24]; ring_middle[16..24].copy_from_slice(&inner);
                let middle = if middle_tree { [1usize<<63,middle_nodes[0].as_ptr() as usize,depth,1,0] }
                    else { [3,ring_middle.as_ptr() as usize,1,2,0] }; // nonwrapped: physical 2
                let mut outer_nodes: Vec<Box<[usize; 64]>> = (0..=depth).map(|_| Box::new([0;64])).collect();
                outer_nodes[depth][1..6].copy_from_slice(&middle);
                store_half(&mut outer_nodes[depth][..],0x1c2,1);
                for k in (0..depth).rev() { outer_nodes[k][0x1c8/8]=outer_nodes[k+1].as_ptr() as usize; }
                let mut ring_outer = [0usize;15]; ring_outer[..5].copy_from_slice(&middle);
                let mut row=[0usize;7];
                row[3..].copy_from_slice(&if outer_tree { [1usize<<63,outer_nodes[0].as_ptr() as usize,depth,1] }
                    else { [3,ring_outer.as_ptr() as usize,2,2] }); // wrapped: physical 0
                let snapshot=(row,ring_outer,ring_middle,inner,payload);
                let (out,got)=invoke(&row);
                assert_eq!(out,[1,17,23,31]);
                let expected=if inner_tree { let root=if empty {0} else {base}; let tag=usize::from(!empty);
                    [tag,0,root,3,tag,0,root,3,if empty {0} else {7}] }
                    else if empty { [2,base,base,base,base,0,base,base,0] }
                    else { [2,base+260,base+320,base,base+80,0,base+320,base,4] };
                assert_eq!(got,Some(expected));
                assert_eq!(snapshot,(row,ring_outer,ring_middle,inner,payload));
            } } }
        } }
        // Missing outer/middle skips collector and preserves inactive output words.
        for row in [[0;7],[0,0,0,1usize<<63,0,0,0]] {
            assert_eq!(invoke(&row),([0,99,99,99],None));
        }
        for middle in [[0;5],[1usize<<63,0,0,0,0]] {
            let row=[0,0,0,1,middle.as_ptr() as usize,0,1];
            assert_eq!(invoke(&row),([0,99,99,99],None));
        }
        // Nonempty root stops descent even when height is nonzero.
        let mut node=[0usize;64]; store_half(&mut node,0x1c2,1);
        assert_eq!(unsafe { tree(node.as_ptr() as usize,9,0x1c2,0x1c8,8) },Some(node.as_ptr() as usize+8));
        store_half(&mut node,0x1c2,0);
        assert_eq!(unsafe { tree(node.as_ptr() as usize,0,0x1c2,0x1c8,8) },None);
    }
    #[test]
    fn ring_slices_exhaustive() {
        for cap in 1..33 { for head in 0..cap { for len in 0..=cap {
            let payload=vec![[0u8;20];cap]; let base=payload.as_ptr() as usize;
            let inner=[cap,base,head,len,0,0,0,0];
            let middle=[1,inner.as_ptr() as usize,0,1,0];
            let row=[0,0,0,1,middle.as_ptr() as usize,0,1];
            let (out,it)=invoke(&row); assert_eq!(out[0],1);let it=it.unwrap();
            let actual:Vec<_>=(it[1]..it[2]).step_by(20).chain((it[3]..it[4]).step_by(20)).collect();
            let oracle:Vec<_>=(0..len).map(|i|base+((head+i)%cap)*20).collect();
            assert_eq!(actual,oracle,"{cap}/{head}/{len}");
            assert_eq!(it[0],2);assert_eq!(it[5],0);assert_eq!(it[6],it[2]);assert_eq!(it[7],base);
            assert_eq!(it[8],len.saturating_sub(cap-head));
        } } }
    }
}

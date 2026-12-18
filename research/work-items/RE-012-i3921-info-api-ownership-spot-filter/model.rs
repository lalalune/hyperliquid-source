// MIT. Independently authored projection of node #115 0x294cc60.
// Tree traversal and allocator effects are supplied as explicit callbacks.
#[derive(Clone, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct Row(pub [u64; 16]);

#[unsafe(no_mangle)]
pub fn retain_row(r: &Row) -> bool {
    f64::from_bits(r.0[13]) != 0.0 || f64::from_bits(r.0[14]) != 0.0
        || r.0[2] != 0 || r.0[6] != 0 || (r.0[8] & 1) != 0
}

pub trait Rows { fn take(&mut self) -> Option<Row>; }
// The key at native ring-entry +0 is deliberately omitted from the reply.
pub struct Ring { pub entries: Vec<(u64, Row)>, pub head: usize, pub remaining: usize }
impl Rows for Ring {
    fn take(&mut self) -> Option<Row> {
        if self.remaining == 0 { return None; }
        assert!(self.head < self.entries.len());
        let index = self.head;
        self.head = if index + 1 < self.entries.len() { index + 1 } else { 0 };
        self.remaining -= 1;
        // Reading bits models a native move: consumed slots are never reused here.
        Some(self.entries[index].1.clone())
    }
}
pub struct Tree<F>(pub F);
impl<F: FnMut() -> Option<Row>> Rows for Tree<F> {
    fn take(&mut self) -> Option<Row> { (self.0)() }
}

pub fn next_retained<S: Rows>(source: &mut S, mut release: impl FnMut(u64, u64, u32)) -> Option<Row> {
    loop {
        let row = source.take()?;
        // Native Option niche. No payload read/release on this termination path.
        if row.0[0] == 2 { return None; }
        if retain_row(&row) { return Some(row); }
        let capacity = row.0[10];
        if capacity != 0 { release(row.0[11], capacity, 0); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn row() -> Row { Row([0;16]) }
    #[test] fn offsets_and_shape() {
        assert_eq!(std::mem::size_of::<Row>(),128);
        assert_eq!(std::mem::align_of::<Row>(),8);
        assert_eq!(std::mem::size_of::<(u64, Row)>(),136);
    }
    #[test] fn ieee_boundaries_and_independent_bit_oracle() {
        // UCOMISD + JNE/JP keeps everything except either sign of zero.
        let bits=[0,1<<63,1,(1<<63)|1,1f64.to_bits(),(-1f64).to_bits(),
                  f64::INFINITY.to_bits(),f64::NEG_INFINITY.to_bits(),
                  0x7ff8000000000001,0x7ff0000000000001,0xfff8000000000001];
        for a in bits { for b in bits { for flags in 0..8 {
            let mut r=row();r.0[13]=a;r.0[14]=b;
            r.0[2]=(flags&1) as u64;r.0[6]=(flags&2) as u64;r.0[8]=(flags>>2) as u64;
            let expected=(a & 0x7fffffffffffffff)!=0 || (b & 0x7fffffffffffffff)!=0 || flags!=0;
            assert_eq!(retain_row(&r),expected);
        } } }
    }
    #[test] fn ignored_fields_and_low_bit() {
        for index in [0,1,3,4,5,7,9,10,11,12,15] {
            let mut r=row();r.0[index]=u64::MAX;assert!(!retain_row(&r));
        }
        for value in [0,2,4,u64::MAX-1] {let mut r=row();r.0[8]=value;assert!(!retain_row(&r));}
        for value in [1,3,u64::MAX] {let mut r=row();r.0[8]=value;assert!(retain_row(&r));}
        for index in [2,6] {let mut r=row();r.0[index]=1<<63;assert!(retain_row(&r));}
    }
    #[test] fn ring_wrap_drop_and_move_preserve_every_word() {
        let mut rejected=row();rejected.0[10]=17;rejected.0[11]=0x1234;
        let mut kept=Row(std::array::from_fn(|i|0x100+i as u64));kept.0[0]=1;
        let mut ring=Ring{entries:vec![(99,kept.clone()),(88,rejected)],head:1,remaining:2};
        let mut drops=vec![];
        assert_eq!(next_retained(&mut ring,|p,n,z|drops.push((p,n,z))),Some(kept));
        assert_eq!(drops,vec![(0x1234,17,0)]);assert_eq!((ring.head,ring.remaining),(1,0));
        assert_eq!(next_retained(&mut ring,|_,_,_|panic!("extra release")),None);
    }
    #[test] fn empty_capacity_and_niche_stop() {
        let mut niche=Row([u64::MAX;16]);niche.0[0]=2;
        let mut ring=Ring{entries:vec![(0,row()),(0,niche),(0,row())],head:0,remaining:3};
        assert_eq!(next_retained(&mut ring,|_,_,_|panic!("release")),None);
        assert_eq!((ring.head,ring.remaining),(2,1));
        let mut empty=Ring{entries:vec![],head:0,remaining:0};
        assert_eq!(next_retained(&mut empty,|_,_,_|panic!("release")),None);
    }
    #[test] fn tree_callback_has_same_filter_and_transfer() {
        let mut rejected=row();rejected.0[10]=5;rejected.0[11]=0x5678;
        let mut kept=row();kept.0[6]=1;
        let mut input=vec![rejected,kept.clone()].into_iter();let mut calls=0;
        let mut tree=Tree(||{calls+=1;input.next()});let mut drops=vec![];
        assert_eq!(next_retained(&mut tree,|p,n,z|drops.push((p,n,z))),Some(kept));
        assert_eq!(next_retained(&mut tree,|_,_,_|panic!("release")),None);
        assert_eq!(calls,3);assert_eq!(drops,vec![(0x5678,5,0)]);
    }
    #[test] fn ordered_releases_and_no_release_of_kept_name() {
        let make=|p,n|{let mut r=row();r.0[10]=n;r.0[11]=p;r};
        let mut kept=make(30,99);kept.0[13]=f64::NAN.to_bits();
        let mut ring=Ring{entries:vec![(0,make(10,1)),(0,make(11,0)),(0,make(20,2)),(0,kept.clone())],head:0,remaining:4};
        let mut log=vec![];assert_eq!(next_retained(&mut ring,|p,n,z|log.push((p,n,z))),Some(kept));
        assert_eq!(log,vec![(10,1,0),(20,2,0)]);
    }
}

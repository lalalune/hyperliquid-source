// MIT. Native-layout compatible witness; application type names remain unknown.
use size_model::*;
use std::collections::VecDeque;
use std::hint::black_box;
#[repr(C)]
#[derive(Clone)]
pub struct Row { pub first: Limbs<u64>, pub second: Limbs<u64>, pub tail: u8 }
impl Encode for Row {
    fn encode<E: Encoder>(&self,e:&mut E)->Res {
        Fields { v:&self.tail, s:self.second, r:self.first }.encode(e)?;
        Ok(())
    }
}
pub struct Deque96(pub VecDeque<([u8;20],Row)>);
impl Encode for Deque96 {
    #[inline(never)]
    fn encode<E:Encoder>(&self,e:&mut E)->Res {
        length_ordered(e,self.0.len())?;
        for row in self.0.iter() { row.encode(e)?; }
        Ok(())
    }
}
#[no_mangle]
pub fn deque96(x:&Deque96,e:&mut Sizer)->Res { x.encode(e) }
fn main() {
    black_box(deque96 as fn(&Deque96,&mut Sizer)->Res);
    black_box(<Limbs<u64> as Encode>::encode::<Sizer> as fn(&Limbs<u64>,&mut Sizer)->Res);
    let mut s=SizeWriter {bytes_written:0};
    let _=black_box(varint_u64_ordered(&mut s,black_box(Endian::Big),black_box(7)));
}

// Independently authored model of observed memory operations, not recovered source types.
// Linux x86-64 only; the captured node is never executed by this harness.
#[repr(C)]
#[derive(Copy,Clone)]
pub struct Payload { tag: u64, body: [u64;18] }
#[repr(C)]
pub struct Capture { length: *mut usize, count: usize, output: *mut u8 }
/// Append selected payloads according to the observed unsigned tag predicates.
///
/// # Safety
/// `output` must be aligned for u64 and writable for two additional 712-byte slots.
/// It must not overlap input, capture, or length. `length` must be valid and writable.
/// Count arithmetic and pointer offsets must fit usize/isize. Payload bytes must be initialized.
/// The original type validity and allocator capacity preconditions remain unknown.
#[no_mangle]
pub unsafe fn append_pair(input: &mut [Payload;2], c: &mut Capture) {
 let a = &input[0];
 let atag=a.tag;
 if atag <= 0x8000000000000002 {
  let p=c.output.add(c.count*712);
  p.cast::<u64>().write(7);
  p.add(8).cast::<u64>().write(atag);
  core::ptr::copy_nonoverlapping(a.body.as_ptr(),p.add(16).cast(),18);
  c.count+=1;
 }
 let b = &input[1];
 let btag=b.tag;
 let length=c.length;
 let mut count=c.count;
 if btag.wrapping_add(0x7ffffffffffffffd)>=2 {
  let p=c.output.add(count*712);
  p.cast::<u64>().write(7);
  p.add(8).cast::<u64>().write(btag);
  core::ptr::copy_nonoverlapping(b.body.as_ptr(),p.add(16).cast(),18);
  count+=1;
 }
 length.write(count);
}

#[cfg(test)]
mod tests {
 use super::*;
 #[test]
 fn boundary_matrix_and_untouched_bytes() {
  let tags = [0, 1, 0x7fffffffffffffff, 0x8000000000000000,
   0x8000000000000001, 0x8000000000000002, 0x8000000000000003,
   0x8000000000000004, 0x8000000000000005, u64::MAX];
  for a in tags { for b in tags {
   let mut input=[Payload{tag:a,body:[0x1122334455667788;18]},Payload{tag:b,body:[0x8877665544332211;18]}];
   let mut output=[0xa5a5a5a5a5a5a5a5u64;89*4];
   let mut length=999;
   let mut capture=Capture{length:&mut length,count:1,output:output.as_mut_ptr().cast()};
   unsafe { append_pair(&mut input,&mut capture) };
   // Explicit branch outcomes from unsigned ja and wrapping add / jb in #115.
   let first = matches!(a,0|1|0x7fffffffffffffff|0x8000000000000000|0x8000000000000001|0x8000000000000002);
   let second = !matches!(b,0x8000000000000003|0x8000000000000004);
   assert_eq!(length,1+first as usize+second as usize);
   assert_eq!(capture.count,1+first as usize); // second increments local count only
   let mut expected=[0xa5a5a5a5a5a5a5a5u64;89*4];
   let mut n=1;
   for (keep,payload) in [(first,&input[0]),(second,&input[1])] {
    if keep { expected[n*89]=7;expected[n*89+1]=payload.tag;
     expected[n*89+2..n*89+20].copy_from_slice(&payload.body);n+=1; }
   }
   assert_eq!(output,expected);
  }}
 }
 #[test]
 fn layout() {
  assert_eq!(core::mem::size_of::<Payload>(),152);
  assert_eq!(core::mem::size_of::<Capture>(),24);
  assert_eq!(core::mem::offset_of!(Capture,count),8);
  assert_eq!(core::mem::offset_of!(Capture,output),16);
 }
}

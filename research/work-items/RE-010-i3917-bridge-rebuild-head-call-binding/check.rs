include!("head.rs");
#[export_name = "append_raw"]
fn spy(output: &mut Vec<[u8; 32]>, token: &[u8; 40]) {
    let mut word = [0;32]; word.copy_from_slice(&token[..32]); output.push(word);
}
fn main() {
    assert_eq!(core::mem::size_of::<Head<'_>>(), 32);
    let token = core::array::from_fn(|i| i as u8);
    let payload: [u8;32] = token[..32].try_into().unwrap();
    let mut count=0;
    for offset in [0, 1, 31, 32, 255, 256, 65535, 65536, 0x80000000, u32::MAX] {
        for tag in 0..5 {
            for capacity in [0,1,8] {
                let value = match tag {
                    0 => Head::Static(1, &token),
                    1 => Head::StaticGroup(vec![Head::Static(1,&token), Head::StaticGroup(vec![Head::Static(1,&token)])]),
                    2 => Head::Dynamic(2,&token),
                    3 => Head::DynamicGroup(vec![]),
                    _ => Head::Array(vec![]),
                };
                let mut out=Vec::with_capacity(capacity);out.push([0xa5;32]);
                value.append_head(&mut out,offset);
                let mut expected=vec![[0xa5;32]];
                if tag<2 { for _ in 0..=tag {expected.push(payload);} }
                else {
                    let mut word=[0;32];
                    for i in 0..4 {word[31-i]=((offset as u64 >> (8*i))&255) as u8;}
                    expected.push(word);
                }
                assert_eq!(out,expected);count+=1;
            }
        }
    }
    let mut out=vec![[0xa5;32]];
    Head::StaticGroup(vec![]).append_head(&mut out,123);
    assert_eq!(out,vec![[0xa5;32]]);
    // Even an unnormalized dynamic child receives offset zero in the native static-group arm.
    Head::StaticGroup(vec![Head::Dynamic(2,&token)]).append_head(&mut out,123);
    assert_eq!(out,vec![[0xa5;32],[0;32]]);
    println!("{} head cases plus empty-group and recursive-zero controls passed",count);
}

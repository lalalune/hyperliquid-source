use node115_position_transition::tree::{UpdateError, upsert_growing};

#[test]
fn upsert_growing_rejects_cyclic_and_corrupted_nonfull_ancestors_before_mutation() {
    const PARENT: usize = 0x2c0;
    const EDGE: usize = 0x320;
    const COUNT: usize = 0x322;
    const CHILDREN: usize = 0x328;

    let read_u64 = |img: &[u8], off: usize| -> u64 {
        u64::from_le_bytes(img[off..off + 8].try_into().unwrap())
    };
    let read_u16 = |img: &[u8], off: usize| -> u16 {
        u16::from_le_bytes(img[off..off + 2].try_into().unwrap())
    };

    let mut image = vec![0u8; 32];
    for key in 0..137u64 {
        upsert_growing(&mut image, 8, key, [0; 64]).unwrap();
    }
    assert_eq!(read_u64(&image, 16), 2);
    let root = read_u64(&image, 8) as usize;
    let rn = read_u16(&image, root + COUNT) as usize;
    assert!(rn < 11);
    let child = read_u64(&image, root + CHILDREN + 8 * rn) as usize;
    assert_eq!(read_u16(&image, child + COUNT), 11);

    image[child + CHILDREN + 8 * 10..child + CHILDREN + 8 * 11]
        .copy_from_slice(&(root as u64).to_le_bytes());
    image[root + PARENT..root + PARENT + 8]
        .copy_from_slice(&(child as u64).to_le_bytes());
    image[root + EDGE..root + EDGE + 2].copy_from_slice(&10u16.to_le_bytes());

    let before = image.clone();
    assert_eq!(
        upsert_growing(&mut image, 8, 137, [0; 64]),
        Err(UpdateError::InvalidImage)
    );
    assert_eq!(image, before);

    let mut img1 = vec![0u8; 32];
    for key in 0..18u64 {
        upsert_growing(&mut img1, 8, key, [0; 64]).unwrap();
    }
    let root1 = read_u64(&img1, 8) as usize;
    img1[root1 + PARENT..root1 + PARENT + 8].copy_from_slice(&99u64.to_le_bytes());
    let before1 = img1.clone();
    assert_eq!(
        upsert_growing(&mut img1, 8, 18, [0; 64]),
        Err(UpdateError::InvalidImage)
    );
    assert_eq!(img1, before1);
}

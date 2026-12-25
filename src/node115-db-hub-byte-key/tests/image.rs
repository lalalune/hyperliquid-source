use node115_db_hub_byte_key::image::{ImageError::*, checkpoint_object};

#[test]
fn reject_invalid_images_without_following_host_pointers() {
    let mut hub = [0; 40];
    assert_eq!(checkpoint_object(&hub[..32], 0, &[], 1, 0), Ok(None));
    hub[24] = 8;
    hub[32..].fill(255);
    let check = |bytes: &[u8]| checkpoint_object(&hub, 8, bytes, 1, 2);
    let mut node = [0; 128];
    node[112] = 8;
    assert_eq!(check(&node), Err(VisitLimit));
    assert_eq!(check(&node[..119]), Err(Unmapped));
    node[112] = 0;
    assert_eq!(check(&node), Err(NullLink));
    node[99] = 1;
    assert_eq!(check(&node), Err(OverlappingFields));
    node[99] = 0;
    node[98] = 2;
    assert_eq!(check(&node), Err(UnsortedKeys));
    node[101] = 1;
    node[16..24].fill(255);
    assert_eq!(check(&node), Err(AddressOverflow));
}

#[test]
fn empty_root_descends_to_slot_zero_only_with_height() {
    let mut hub = [0; 40];
    hub[24] = 8;
    let mut nodes = [0; 229];
    nodes[112] = 136;
    nodes[128 + 98] = 1;
    nodes[128 + 100] = 255;
    nodes[128 + 8] = 64;
    assert_eq!(checkpoint_object(&hub, 8, &nodes, 255, 2), Ok(None));
    hub[32] = 1;
    assert_eq!(checkpoint_object(&hub, 8, &nodes, 0xffff, 2), Ok(Some(80)));
}

// MIT. Helper return images, not MessagePack wire bytes.
// Zero in the witness denotes an unspecified byte, never a required fill.
pub const fn project(key: &[u8; 32], value: &[u8; 48]) -> Result<[u8; 72], [u8; 32]> {
    if key[0] != 9 {
        return Err(*key);
    }
    if u32::from_le_bytes([value[36], value[37], value[38], value[39]]) == 0 {
        return Err(*value.first_chunk::<32>().unwrap());
    }
    let mut row = [0; 72];
    row.split_at_mut(20).0.copy_from_slice(key.split_at(1).1.split_at(20).0);
    row.split_at_mut(24).1.copy_from_slice(value);
    Ok(row)
}

// Distinct origin labels. Branch discriminators are tested separately.
const fn labels<const N: usize>(base: u8) -> [u8; N] {
    let mut a = [0; N];
    let mut i = 0;
    while i < N {
        a[i] = base + i as u8;
        i += 1;
    }
    a
}

const fn witness() -> [u8; 136] {
    let mut k = labels(1);
    let mut v = labels(64);
    let mut out = [0; 136];
    let Err(e) = project(&k, &v) else { panic!() };
    out.split_at_mut(72).1.split_at_mut(32).0.copy_from_slice(&e);
    k[0] = 9;
    let Ok(row) = project(&k, &v) else { panic!() };
    out.split_at_mut(72).0.copy_from_slice(&row);
    v.split_at_mut(36).1.split_at_mut(4).0.copy_from_slice(&[0; 4]);
    let Err(e) = project(&k, &v) else { panic!() };
    out.split_at_mut(104).1.copy_from_slice(&e);
    v[39] = 1;
    assert!(project(&k, &v).is_ok());
    out
}

#[used]
#[link_section = ".witness"]
static ORIGINS: [u8; 136] = witness();

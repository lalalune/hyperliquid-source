use node115_staking_projection::profiles::ProfileSet;

fn fields(root: u64, height: u64, count: u64) -> [u8; 32] {
    let mut f = [0u8; 32];
    f[0..8].copy_from_slice(&root.to_le_bytes());
    f[8..16].copy_from_slice(&height.to_le_bytes());
    f[16..24].copy_from_slice(&count.to_le_bytes());
    f
}

fn write_node(
    arena: &mut [u8],
    offset: usize,
    parent: u64,
    edge: u16,
    key_byte: u8,
    children: &[u64],
) {
    arena[offset..offset + 48].fill(key_byte);
    arena[offset + 0x210..offset + 0x218].copy_from_slice(&parent.to_le_bytes());
    arena[offset + 0x218..offset + 0x21a].copy_from_slice(&edge.to_le_bytes());
    arena[offset + 0x21a..offset + 0x21c].copy_from_slice(&1u16.to_le_bytes());
    for (i, &c) in children.iter().enumerate() {
        arena[offset + 0x220 + 8 * i..offset + 0x228 + 8 * i].copy_from_slice(&c.to_le_bytes());
    }
}

#[test]
fn same_profiles_rejects_dag_revisit_and_cycles() {
    let base = 8u64;
    let mut dag_arena = vec![0u8; 3 * 544];
    // Root at offset 0 (addr 8) points both children to the same leaf at offset 640 (addr 648, edge 0).
    write_node(&mut dag_arena, 0, 0, 0, 2, &[base + 640, base + 640]);
    write_node(&mut dag_arena, 640, base, 0, 1, &[]);

    // 1. count = 4 loops (leaf -> root -> leaf -> root) and returns Some(true) instead of None.
    let f4 = fields(base, 1, 4);
    let dag4 = ProfileSet {
        fields: &f4,
        arena: &dag_arena,
        base,
    };
    assert_eq!(dag4.same_profiles(dag4), None);

    // 2. Self-looping root with non-zero parent must be rejected.
    let mut loop_arena = vec![0u8; 2 * 544];
    write_node(&mut loop_arena, 0, base, 0, 1, &[base, base]);
    let self_loop = ProfileSet {
        fields: &f4,
        arena: &loop_arena,
        base,
    };
    assert_eq!(self_loop.same_profiles(self_loop), None);

    // 3. count = u64::MAX on DAG must reject immediately instead of hanging 2^64 iterations.
    let f_max = fields(base, 1, u64::MAX);
    let dag_max = ProfileSet {
        fields: &f_max,
        arena: &dag_arena,
        base,
    };
    assert_eq!(dag_max.same_profiles(dag_max), None);

    // 4. Valid height-1 tree with two distinct leaves still compares equal.
    let mut valid_arena = vec![0u8; 2 * 544 + 640];
    write_node(&mut valid_arena, 0, 0, 0, 2, &[base + 640, base + 1184]);
    write_node(&mut valid_arena, 640, base, 0, 1, &[]);
    write_node(&mut valid_arena, 1184, base, 1, 3, &[]);
    let f3 = fields(base, 1, 3);
    let valid = ProfileSet {
        fields: &f3,
        arena: &valid_arena,
        base,
    };
    assert_eq!(valid.same_profiles(valid), Some(true));
}

// SPDX-License-Identifier: MIT
// Target-grounded and adversarial tests for node #115 PerpMeta margin-table
// tier selector (0x3c43150..0x3c432f4, cmp edx, 0x32 builtin threshold;
// SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
#![forbid(unsafe_code)]

use node115_perp_tier_selector::{Frontier, Inputs, Node, RingRow, RowOrigin, Storage, select};

fn empty_ring() -> Storage<'static> {
    Storage::Ring {
        head: 0,
        count: 0,
        rows: &[],
    }
}

#[test]
fn builtin_global_path_enforces_exact_key_50_threshold_and_guard() {
    // key 0 and key 49 (0x31) take the builtin global table path.
    for key in [0_u32, 1, 25, 49] {
        let out = select(Inputs {
            key,
            guard: 0,
            retained: 0x1234_5678,
            storage: empty_ring(),
        });
        assert_eq!(
            out,
            Some(Frontier::Returned {
                words: [1, 0, 0x1234_5678],
                origin: RowOrigin::Global {
                    index: key,
                    byte_offset: 0,
                },
            })
        );

        // Nonzero guard diverts to BeforeInitialize before reading global table.
        let init = select(Inputs {
            key,
            guard: 1,
            retained: 0xdead_beef,
            storage: empty_ring(),
        });
        assert_eq!(
            init,
            Some(Frontier::BeforeInitialize {
                key,
                retained: 0xdead_beef,
            })
        );
    }

    // key 50 (0x32) crosses into dynamic storage (not global), hitting BeforeDiagnostic on empty ring.
    assert_eq!(
        select(Inputs {
            key: 50,
            guard: 1,
            retained: 99,
            storage: empty_ring(),
        }),
        Some(Frontier::BeforeDiagnostic)
    );
}

#[test]
fn btree_storage_lookup_hits_root_internal_and_leaves_with_offset_24() {
    // Height-1 B-tree: root node 0 with keys [100, 200] and 3 leaf children (1, 2, 3).
    let nodes = [
        Node {
            keys: &[100, 200],
            children: &[1, 2, 3],
            fields: &[[10, 11, 12], [20, 21, 22]],
        },
        Node {
            keys: &[50, 75],
            children: &[],
            fields: &[[1, 2, 3], [4, 5, 6]],
        },
        Node {
            keys: &[150],
            children: &[],
            fields: &[[7, 8, 9]],
        },
        Node {
            keys: &[250, 300],
            children: &[],
            fields: &[[30, 31, 32], [40, 41, 42]],
        },
    ];
    let mk = |key| Inputs {
        key,
        guard: 7, // ignored for key >= 50
        retained: 0,
        storage: Storage::Tree {
            root: Some(0),
            height: 1,
            nodes: &nodes,
        },
    };

    assert_eq!(
        select(mk(100)),
        Some(Frontier::Returned {
            words: [10, 11, 12],
            origin: RowOrigin::Tree {
                node: 0,
                slot: 0,
                byte_offset: 24,
            },
        })
    );
    assert_eq!(
        select(mk(50)),
        Some(Frontier::Returned {
            words: [1, 2, 3],
            origin: RowOrigin::Tree {
                node: 1,
                slot: 0,
                byte_offset: 24,
            },
        })
    );
    assert_eq!(
        select(mk(150)),
        Some(Frontier::Returned {
            words: [7, 8, 9],
            origin: RowOrigin::Tree {
                node: 2,
                slot: 0,
                byte_offset: 24,
            },
        })
    );
    assert_eq!(
        select(mk(300)),
        Some(Frontier::Returned {
            words: [40, 41, 42],
            origin: RowOrigin::Tree {
                node: 3,
                slot: 1,
                byte_offset: 24,
            },
        })
    );

    // Misses in all gaps and empty root return BeforeDiagnostic.
    for miss in [51, 99, 101, 199, 201, 301, u32::MAX] {
        assert_eq!(select(mk(miss)), Some(Frontier::BeforeDiagnostic));
    }
    assert_eq!(
        select(Inputs {
            key: 100,
            guard: 0,
            retained: 0,
            storage: Storage::Tree {
                root: None,
                height: 0,
                nodes: &[],
            },
        }),
        Some(Frontier::BeforeDiagnostic)
    );
}

#[test]
fn ring_storage_wrapped_binary_search_returns_physical_index_and_offset_32() {
    // Capacity 5, head = 3, count = 4 -> logical order indices [3, 4, 0, 1] with keys [50, 80, 120, 200].
    // Slot 2 is unused garbage (key = 9999) and must never match.
    let rows = [
        RingRow {
            key: 120,
            fields: [3, 30, 300],
        },
        RingRow {
            key: 200,
            fields: [4, 40, 400],
        },
        RingRow {
            key: 9999,
            fields: [9, 9, 9],
        },
        RingRow {
            key: 50,
            fields: [1, 10, 100],
        },
        RingRow {
            key: 80,
            fields: [2, 20, 200],
        },
    ];
    let mk = |key| Inputs {
        key,
        guard: 0,
        retained: 0,
        storage: Storage::Ring {
            head: 3,
            count: 4,
            rows: &rows,
        },
    };

    assert_eq!(
        select(mk(50)),
        Some(Frontier::Returned {
            words: [1, 10, 100],
            origin: RowOrigin::Ring {
                physical: 3,
                byte_offset: 32,
            },
        })
    );
    assert_eq!(
        select(mk(80)),
        Some(Frontier::Returned {
            words: [2, 20, 200],
            origin: RowOrigin::Ring {
                physical: 4,
                byte_offset: 32,
            },
        })
    );
    assert_eq!(
        select(mk(120)),
        Some(Frontier::Returned {
            words: [3, 30, 300],
            origin: RowOrigin::Ring {
                physical: 0,
                byte_offset: 32,
            },
        })
    );
    assert_eq!(
        select(mk(200)),
        Some(Frontier::Returned {
            words: [4, 40, 400],
            origin: RowOrigin::Ring {
                physical: 1,
                byte_offset: 32,
            },
        })
    );
    // Unused slot key and non-present keys must miss.
    for miss in [51, 119, 201, 9999] {
        assert_eq!(select(mk(miss)), Some(Frontier::BeforeDiagnostic));
    }
}

#[test]
fn invalid_storage_invariants_are_refused_even_for_builtin_keys() {
    // 1. Tree height > 3 refused.
    assert_eq!(
        select(Inputs {
            key: 1,
            guard: 0,
            retained: 0,
            storage: Storage::Tree {
                root: None,
                height: 4,
                nodes: &[],
            },
        }),
        None
    );

    // 2. Unsorted or duplicate keys in tree node refused.
    let dup_nodes = [Node {
        keys: &[60, 60],
        children: &[],
        fields: &[[0; 3], [0; 3]],
    }];
    assert_eq!(
        select(Inputs {
            key: 60,
            guard: 0,
            retained: 0,
            storage: Storage::Tree {
                root: Some(0),
                height: 0,
                nodes: &dup_nodes,
            },
        }),
        None
    );

    // 3. Cycle in tree refused (node 0 points to itself).
    let cyclic = [Node {
        keys: &[60],
        children: &[0, 0],
        fields: &[[0; 3]],
    }];
    assert_eq!(
        select(Inputs {
            key: 60,
            guard: 0,
            retained: 0,
            storage: Storage::Tree {
                root: Some(0),
                height: 1,
                nodes: &cyclic,
            },
        }),
        None
    );

    // 4. Mismatched fields/keys length refused.
    let bad_fields = [Node {
        keys: &[60, 70],
        children: &[],
        fields: &[[0; 3]],
    }];
    assert_eq!(
        select(Inputs {
            key: 60,
            guard: 0,
            retained: 0,
            storage: Storage::Tree {
                root: Some(0),
                height: 0,
                nodes: &bad_fields,
            },
        }),
        None
    );

    // 5. Ring capacity == 0 with nonzero head, count > capacity, head >= capacity, capacity > 16, unsorted wrap.
    assert_eq!(
        select(Inputs {
            key: 50,
            guard: 0,
            retained: 0,
            storage: Storage::Ring {
                head: 1,
                count: 0,
                rows: &[],
            },
        }),
        None
    );
    let unsorted_ring = [
        RingRow {
            key: 60,
            fields: [0; 3],
        },
        RingRow {
            key: 100,
            fields: [0; 3],
        },
    ];
    assert_eq!(
        select(Inputs {
            key: 60,
            guard: 0,
            retained: 0,
            storage: Storage::Ring {
                head: 1,
                count: 2,
                rows: &unsorted_ring, // logical order [100, 60] is descending!
            },
        }),
        None
    );
    let oversized = [RingRow {
        key: 50,
        fields: [0; 3],
    }; 17];
    assert_eq!(
        select(Inputs {
            key: 50,
            guard: 0,
            retained: 0,
            storage: Storage::Ring {
                head: 0,
                count: 1,
                rows: &oversized,
            },
        }),
        None
    );
}

use crate::index::{ArchiveIndex, Table};
use node115_rocksdb_checkpoint::NativeHub;
use std::sync::Arc;

// Layout of the three initialized routes at 0x5b57a00. The pending trees
// and the writer payloads are outside the reader projection.
use db_router::Writer;
use std::collections::BTreeMap;
use std::mem::offset_of;

struct Route<const N: usize> {
    table: Table,
    writer: Option<Writer>,
    pending: Option<BTreeMap<[u32; 4], [u32; N]>>,
}

struct Routes {
    txs: Route<8>,
    numbers: Route<8>,
    blocks: Route<4>,
}

#[inline(never)]
fn readers(routes: &Routes) -> ArchiveIndex {
    ArchiveIndex {
        txs: routes.txs.table.clone(),
        numbers: routes.numbers.table.clone(),
        blocks: routes.blocks.table.clone(),
    }
}

pub fn project(hub: &NativeHub) -> ArchiveIndex {
    let ArchiveIndex {
        txs,
        numbers,
        blocks,
    } = ArchiveIndex::new(hub).unwrap();
    let routes = Routes {
        txs: Route {
            table: txs,
            writer: None,
            pending: None,
        },
        numbers: Route {
            table: numbers,
            writer: None,
            pending: None,
        },
        blocks: Route {
            table: blocks,
            writer: None,
            pending: None,
        },
    };
    assert_eq!(size_of::<Table>(), 40);
    assert_eq!(size_of::<ArchiveIndex>(), 120);
    assert_eq!(
        [
            offset_of!(Routes, txs.table),
            offset_of!(Routes, numbers.table),
            offset_of!(Routes, blocks.table)
        ],
        [32, 280, 528]
    );
    assert_eq!(
        [
            offset_of!(ArchiveIndex, txs),
            offset_of!(ArchiveIndex, numbers),
            offset_of!(ArchiveIndex, blocks)
        ],
        [0, 40, 80]
    );
    assert!(routes.txs.writer.is_none() && routes.txs.pending.is_none());
    assert!(routes.numbers.writer.is_none() && routes.numbers.pending.is_none());
    assert!(routes.blocks.writer.is_none() && routes.blocks.pending.is_none());
    let project: fn(&Routes) -> ArchiveIndex =
        std::hint::black_box(readers as fn(&Routes) -> ArchiveIndex);
    let result = project(&routes);
    for (from, to) in [
        (&routes.txs.table, &result.txs),
        (&routes.numbers.table, &result.numbers),
        (&routes.blocks.table, &result.blocks),
    ] {
        assert_eq!(from.prefix, to.prefix);
        assert_ne!(from.prefix.as_ptr(), to.prefix.as_ptr());
        assert!(Arc::ptr_eq(&from.db, &to.db));
        assert_eq!(from.kind, to.kind);
    }
    // The derive(Clone) of ArchiveIndex, reached through a function pointer as
    // the request extension clone at 0x2a06530 reaches 0x232ae70.
    let dup: fn(&ArchiveIndex) -> ArchiveIndex =
        std::hint::black_box(<ArchiveIndex as Clone>::clone as fn(&ArchiveIndex) -> ArchiveIndex);
    let copy = dup(&result);
    for (from, to) in [
        (&result.txs, &copy.txs),
        (&result.numbers, &copy.numbers),
        (&result.blocks, &copy.blocks),
    ] {
        assert_eq!(from.prefix, to.prefix);
        assert!(Arc::ptr_eq(&from.db, &to.db));
        assert_eq!(from.kind, to.kind);
    }
    copy
}

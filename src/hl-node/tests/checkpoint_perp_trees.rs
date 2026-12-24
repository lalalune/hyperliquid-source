//! Synthetic compact slot 1 from the #115 collector, outside the book vector.
//! Each of its six populated maps has 5 + 1 + 5 rows in traversal order.
use hl_node::checkpoint_root::Node115RootReport;
use node115_abci::abci_hash::{CaptureSlot, compute_reduction_node_root, encode_reduction_node};
use std::collections::BTreeMap;

const FIXTURE: &str =
    include_str!("../../../research/work-items/RE-009-i11359-pair23-B-compact/slot1.tsv");
const SEALED: &str =
    include_str!("../../../research/work-items/RE-009-i11359-pair23-B-compact/sealed-root.txt");
type Allocations = BTreeMap<u64, Vec<u8>>;

fn decode(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn word(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

struct Fixture {
    image: Vec<u8>,
    data: Allocations,
    encoding: Vec<u8>,
    digest: Vec<u8>,
}

impl Fixture {
    fn read() -> Self {
        // RE-009-node115-complete-compact-roots, sealed image at height 41.
        let mut image = vec![0; 0x42c8];
        image[0x28] = 41;
        for off in [0x1b40 + 0x300, 0x1ec8, 0x2278] {
            image[0x1108 + off] = 2;
        }
        let mut rows: BTreeMap<_, _> = FIXTURE
            .lines()
            .map(|line| {
                let (k, v) = line.split_once('\t').unwrap();
                (k, decode(v))
            })
            .collect();
        image[0x3ac0..0x3ad8].copy_from_slice(&rows.remove("header").unwrap());
        let encoding = rows.remove("encoding").unwrap();
        let digest = rows.remove("digest").unwrap();
        let data = rows
            .into_iter()
            .map(|(k, v)| (k.parse().unwrap(), v))
            .collect();
        Self {
            image,
            data,
            encoding,
            digest,
        }
    }

    fn report(&self, parts: &Allocations) -> Node115RootReport {
        let refs = parts.iter().map(|(&k, v)| (k, v.as_slice())).collect();
        Node115RootReport::from_compact_exchange_with_allocations(&self.image, 41, &refs).unwrap()
    }

    fn reject(&self, parts: &Allocations) {
        let report = self.report(parts);
        assert_eq!(
            report.missing_slots().map(|s| s.index).collect::<Vec<_>>(),
            [1]
        );
        assert!(report.compute_state_root().is_err());
    }

    fn maps(&self) -> [Map; 6] {
        let dex = word(&self.image, 0x3ac8);
        let left = word(&self.data[&dex], 416 + 8);
        let right = word(&self.data[&dex], 448 + 8);
        // Convert inner maps before copying the outer separators into rings.
        [
            Map::new(dex, 312, 8, 0x60, 24, 0x170),
            Map::new(left, 0, 8, 0x60, 104, 0x4e0),
            Map::new(right, 0, 8, 0x60, 88, 0x430),
            Map::new(dex, 416, 0x168, 0, 32, 0x248),
            Map::new(dex, 448, 0x168, 0, 32, 0x248),
            Map::new(dex, 480, 0x4d8, 0, 112, 0x538),
        ]
    }
}

struct Map {
    owner: u64,
    at: usize,
    keys: usize,
    values: usize,
    width: usize,
    edges: usize,
}

impl Map {
    fn new(owner: u64, at: usize, keys: usize, values: usize, width: usize, edges: usize) -> Self {
        Self {
            owner,
            at,
            keys,
            values,
            width,
            edges,
        }
    }

    fn root(&self, data: &Allocations) -> u64 {
        word(&data[&self.owner], self.at + 8)
    }

    fn key_width(&self) -> usize {
        if self.keys == 0x168 { 20 } else { 8 }
    }

    fn wrap(&self, data: &mut Allocations) {
        let root = self.root(data);
        let left = word(&data[&root], self.edges);
        let right = word(&data[&root], self.edges + 8);
        let key = self.key_width();
        let value = key.next_multiple_of(8);
        let stride = value + self.width;
        let mut ring = vec![0xa5; 12 * stride];
        let mut slot = 8;
        for (id, rows) in [(left, 5), (root, 1), (right, 5)] {
            let src = &data[&id];
            for i in 0..rows {
                let key_at = self.keys + key * i;
                let val_at = self.values + self.width * i;
                let dest = &mut ring[slot * stride..(slot + 1) * stride];
                dest[..key].copy_from_slice(&src[key_at..key_at + key]);
                dest[value..].copy_from_slice(&src[val_at..val_at + self.width]);
                slot = (slot + 1) % 12;
            }
        }
        data.insert(root, ring);
        data.remove(&left);
        data.remove(&right);
        let field = &mut data.get_mut(&self.owner).unwrap()[self.at..];
        field[..8].copy_from_slice(&12u64.to_le_bytes());
        field[16..24].copy_from_slice(&8u64.to_le_bytes());
    }
}

#[test]
fn every_mixture_of_trees_and_wrapping_rings_matches_the_visitor() {
    let fixture = Fixture::read();
    for mask in (0..64).rev() {
        let mut data = fixture.data.clone();
        // Bits follow the visitor packet's map table. Populate the two
        // inner rings first so their headers propagate to the outer rows.
        for (bit, map) in [0, 3, 4, 1, 2, 5].into_iter().zip(fixture.maps()) {
            if mask & (1 << bit) == 0 {
                map.wrap(&mut data);
            }
        }
        let report = fixture.report(&data);
        let Some(CaptureSlot::Value(node)) = report.slots().nth(1).unwrap().capture else {
            panic!("missing slot 1 at tree mask {mask}");
        };
        assert_eq!(encode_reduction_node(node).unwrap(), fixture.encoding);
        assert_eq!(
            compute_reduction_node_root(node).unwrap().as_slice(),
            fixture.digest
        );
        assert_eq!(
            report.compute_state_root().unwrap().as_slice(),
            decode(SEALED.trim())
        );
    }
}

#[test]
fn empty_trees_do_not_read_the_inactive_pointer_or_height() {
    let fixture = Fixture::read();
    let mut empty = fixture.data.clone();
    let mut tagged = fixture.data.clone();
    for map in fixture.maps() {
        let field = map.at..map.at + 32;
        empty.get_mut(&map.owner).unwrap()[field.clone()].fill(0);
        let tree = &mut tagged.get_mut(&map.owner).unwrap()[field];
        tree[8..24].fill(0xff);
        tree[24..].fill(0);
        // Check the two inner maps while the parent descriptors still reach them.
        let report = fixture.report(&tagged);
        assert!(report.compute_state_root().is_ok());
        assert_eq!(report, fixture.report(&empty));
    }
}

#[test]
fn invalid_materialized_maps_withhold_only_slot_one_and_the_root() {
    let fixture = Fixture::read();
    let maps = fixture.maps();
    assert_eq!(fixture.data.len(), 59);
    for (&id, bytes) in &fixture.data {
        let mut data = fixture.data.clone();
        data.remove(&id);
        fixture.reject(&data);
        // Root nodes reserve twelve edges but use only the first two.
        let end = maps
            .iter()
            .find(|m| m.root(&fixture.data) == id)
            .map_or(bytes.len(), |m| m.edges + 16);
        data.insert(id, bytes[..end - 1].to_vec());
        fixture.reject(&data);
    }

    for m in maps {
        let root = m.root(&fixture.data);
        let left = word(&fixture.data[&root], m.edges);
        let right = word(&fixture.data[&root], m.edges + 8);
        let corrupt = |id: u64, at: usize, replacement: u64| {
            let mut data = fixture.data.clone();
            data.get_mut(&id).unwrap()[at..at + 8].copy_from_slice(&replacement.to_le_bytes());
            fixture.reject(&data);
        };
        corrupt(m.owner, m.at + 8, 0);
        corrupt(m.owner, m.at + 16, u64::MAX);
        corrupt(m.owner, m.at + 24, 10);
        corrupt(m.owner, m.at + 24, 12);
        corrupt(root, m.edges + 8, left);
        let mut data = fixture.data.clone();
        let key = m.keys..m.keys + m.key_width();
        data.get_mut(&right).unwrap()[key.clone()].copy_from_slice(&fixture.data[&left][key]);
        fixture.reject(&data);
    }
}

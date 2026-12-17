//! Upstream crate: the types and accessors that node #115 `consensus` state methods use.
//! Names are descriptive, not recovered. Accessor bodies are stand-ins.
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;
use std::sync::Arc;

pub type Address = [u8; 20];
pub type Digest = [u8; 32];

/// Insertion-ordered ring for few entries, tree for many.
#[derive(Clone)]
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
impl<K: Ord, V> L1Map<K, V> {
    #[inline]
    pub fn contains_key(&self, key: &K) -> bool {
        match self {
            L1Map::Small(ring) => find(ring, key).is_ok(),
            L1Map::Large(tree) => tree.contains_key(key),
        }
    }
}
#[inline(never)]
pub fn find<K: Ord, V>(ring: &VecDeque<(K, V)>, key: &K) -> Result<usize, usize> {
    ring.binary_search_by(|(k, _)| k.cmp(key))
}

#[derive(Clone, Copy)]
pub struct Signature {
    pub r: [u64; 4],
    pub s: [u64; 4],
    pub v: u8,
}
#[derive(Clone, Copy)]
pub struct TimeoutSignature {
    pub round: u64,
    pub signature: Signature,
}
/// A quorum certificate, 104 bytes. Declaration order is the order in which #115 copies
/// the fields. The compiler moves the map to offset 0. The words are five separate scalars.
#[derive(Clone)]
pub struct Qc {
    pub word20: u64,
    pub word28: u64,
    pub word30: u64,
    pub word38: u64,
    pub word40: u64,
    pub digest: Digest,
    pub signatures: L1Map<Address, Signature>,
}
/// A timeout certificate, 144 bytes.
#[derive(Clone)]
pub struct Tc {
    pub round: u64,
    pub high_qc: Qc,
    pub signatures: L1Map<Address, TimeoutSignature>,
}
pub enum Parent {
    Qc(Qc),
    Tc { tc: Tc, extra: Option<Qc> },
}

/// The 46-variant consensus error, 72 bytes. Only three variants own memory.
pub enum Error {
    HardforkMismatch { observed: Hardfork, current: Hardfork },
    BadSignature,
    Data { hash: [u8; 32], rounds: [u64; 4] }, Byte(u8), V04, V05, V06, V07, V08, V09, V0a, V0b, V0c, V0d, V0e, V0f,
    BadSigner(String, String),
    V11, V12,
    BadA(String),
    V14, V15, V16, V17, V18, V19, V1a, V1b, V1c, V1d, V1e, V1f,
    BadB { msg: String, n: u32 },
    V21, V22, V23, V24, V25, V26, V27, V28, V29, V2a, V2b, V2c,
    OutOfOrder { round: u64, parent: u64, grandparent: u64 },
}

/// Validator histories, 0x358 bytes.
#[repr(C)]
pub struct Validators {
    pub _a: [u64; 10],
    pub hardfork: Hardfork,
    pub _b: [u64; 95],
}
impl Validators {
    #[inline(never)]
    pub fn proposer(&self, round: u64, seed: u64) -> Result<Address, Error> {
        black_box((self, round, seed));
        Err(Error::V04)
    }
    #[inline(never)]
    pub fn jailed(&self, round: u64) -> Result<&BTreeSet<Address>, Error> {
        black_box((self, round));
        Err(Error::V04)
    }
    #[inline(never)]
    pub fn stakes(&self, round: u64) -> Result<&L1Map<Address, u64>, Error> {
        black_box((self, round));
        Err(Error::V04)
    }
}

/// The exchange error, 112 bytes with a two-byte tag. Which variants own memory is a stand-in.
pub enum ExchangeError {
    W0, W1, W2, W3, W4, W5, W6, W7, W8, W9, W10, W11, W12, W13, W14, W15,
    W16, W17, W18, W19, W20, W21, W22, W23, W24, W25, W26, W27, W28, W29, W30, W31,
    W32, W33, W34, W35, W36, W37, W38, W39, W40, W41, W42, W43, W44, W45, W46, W47,
    W48, W49, W50, W51, W52, W53, W54, W55, W56, W57, W58, W59, W60, W61, W62, W63,
    W64, W65, W66, W67, W68, W69, W70, W71, W72, W73, W74, W75, W76, W77, W78, W79,
    W80, W81, W82, W83, W84, W85, W86, W87, W88, W89, W90, W91, W92, W93, W94, W95,
    W96, W97, W98, W99, W100, W101, W102, W103, W104, W105, W106, W107, W108, W109, W110, W111,
    W112, W113, W114, W115, W116, W117, W118, W119, W120, W121, W122, W123, W124, W125, W126, W127,
    W128, W129, W130, W131, W132, W133, W134, W135, W136, W137, W138, W139, W140, W141, W142, W143,
    W144, W145, W146, W147, W148, W149, W150, W151, W152, W153, W154, W155, W156, W157, W158, W159,
    W160, W161, W162, W163, W164, W165, W166, W167, W168, W169, W170, W171, W172, W173, W174, W175,
    W176, W177, W178, W179, W180, W181, W182, W183, W184, W185, W186, W187, W188, W189, W190, W191,
    W192, W193, W194, W195, W196, W197, W198, W199, W200, W201, W202, W203, W204, W205, W206, W207,
    W208, W209, W210, W211, W212, W213, W214, W215, W216, W217, W218, W219, W220, W221, W222, W223,
    W224, W225, W226, W227, W228, W229, W230, W231, W232, W233, W234, W235, W236, W237, W238, W239,
    W240, W241, W242, W243, W244, W245, W246, W247, W248, W249, W250, W251, W252, W253, W254, W255,
    W256, W257, W258, W259, W260, W261, W262, W263, W264, W265, W266, W267, W268, W269, W270, W271,
    W272, W273, W274, W275, W276, W277, W278, W279, W280, W281, W282, W283, W284, W285, W286, W287,
    W288, W289, W290, W291, W292, W293, W294, W295, W296, W297, W298, W299, W300, W301, W302, W303,
    W304, W305, W306, W307, W308, W309, W310, W311, W312, W313, W314, W315, W316, W317, W318, W319,
    W320, W321, W322, W323, W324, W325, W326, W327, W328, W329, W330, W331, W332, W333, W334, W335,
    W336, W337, W338, W339, W340, W341, W342, W343, W344, W345, W346, W347, W348, W349, W350, W351,
    W352, W353, W354, W355, W356, W357, W358, W359, W360, W361, W362, W363, W364, W365, W366, W367,
    W368, W369, W370, W371, W372, W373, W374, W375, W376, W377, W378, W379, W380, W381, W382, W383,
    W384, W385, W386, W387, W388, W389, W390, W391, W392, W393, W394, W395, W396, W397, W398, W399,
    W400, W401, W402, W403,
    Text(String),
    Boxed(Box<dyn Send>),
    Wide(u128, [u64; 10]),
    User(Address),
    Pair(String, String),
    Rows(Vec<[u64; 2]>, String),
    List(Vec<String>),
    Shared(Arc<String>),
    Maybe(Option<String>),
    Two(Box<dyn Send>, String),
    Code(u8),
    Tree(BTreeSet<u64>),
    Numbers(Vec<u64>, Vec<u32>),
    Last(Arc<u64>),
}

#[inline(never)]
pub fn encode(actions: &[[u64; 45]], now: u64, key: &Key) -> Result<Vec<u8>, ExchangeError> {
    black_box((actions, now, key));
    Err(ExchangeError::W0)
}
#[inline(never)]
pub fn now() -> u64 {
    black_box(0)
}

pub type Bytes = Arc<Vec<u8>>;
/// The signed part of a timeout, 152 bytes.
pub struct TimeoutBody {
    pub address: Address,
    pub context_a: u64,
    pub context_b: u64,
    pub round: u64,
    pub high_qc: Qc,
}
/// The signed part of a vote, 96 bytes.
pub struct Vote {
    pub digest: Digest,
    pub hardfork: Hardfork,
    pub round: u64,
    pub parent: u64,
    pub grandparent: u64,
    pub address: Address,
}
pub struct Block {
    pub transactions: Vec<Digest>,
    pub parent: Parent,
    pub words: [u64; 4],
}
pub struct Status {
    pub certificate: Qc,
    pub words: [u64; 8],
}
pub struct Peer {
    pub words: [u64; 7],
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Hardfork {
    pub version: u64,
    pub round: u64,
}
pub struct Signed<T> {
    pub signature: Signature,
    pub body: T,
}
/// What a timeout signs, boxed.
pub struct TimeoutPayload {
    pub context_a: u64,
    pub context_b: u64,
    pub round: u64,
    pub certificate_round: u64,
    pub address: Address,
}
pub enum Payload<'a> {
    Block(&'a Block),
    Vote(&'a Vote),
    Timeout(Box<TimeoutPayload>),
    Status(&'a Status),
    Peer(&'a Peer),
}
pub struct Key(pub u8);
impl Key {
    #[inline(never)]
    pub fn sign(&self, digest: Digest) -> Signature {
        black_box((self, digest));
        assert!(black_box(true));
        Signature { r: [0; 4], s: [0; 4], v: 0 }
    }
}
#[inline(never)]
pub fn verify(payload: &Payload, address: &Address, signature: &Signature, stakes: &L1Map<Address, u64>) -> bool {
    black_box((payload, address, signature, stakes));
    black_box(true)
}
/// Messages between tasks, 376 bytes.
pub enum Message {
    Block { transactions: Vec<Digest>, fixed: [u64; 44] },
    Split(Arc<Qc>, Arc<Qc>),
    Vote([u64; 20]),
    Timeout(Signed<TimeoutBody>),
    Tc(Tc),
    Status(Qc),
    Peer([u64; 12]),
    Bytes(Bytes),
    Tick(u64),
}
/// Another user of the queue, so that its growth function belongs to this crate.
#[inline(never)]
pub fn enqueue(queue: &mut Vec<Message>, message: Message) {
    queue.push(message)
}

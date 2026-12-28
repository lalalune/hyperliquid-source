#[repr(C)]
pub struct Block { parents: Vec<[u64; 4]>, body: Body, pub proof: Option<Proof>, tail: [u64; 4] }
#[repr(C)]
pub struct Proof { list: Vec<u64>, a: [u64;52], pub round: CommittedRound }
pub enum Body { Long(Long), Short(Short) }
#[repr(C)]
pub struct Cert { list: std::mem::ManuallyDrop<Option<Vec<u64>>>, a: u64, header: Header }
#[repr(C)]
pub struct Long { first: Cert, a: [u64;8], header: Header, second: Option<Cert>, b: [u64; 19] }
#[repr(C)]
pub struct Short { first: Cert }
const _: () = assert!(std::mem::size_of::<Body>() == 0x160);
const _: () = assert!(std::mem::size_of::<Block>() == 0x358);

impl Block {
    #[inline]
    pub fn parent(&self) -> Round { self.selected().header.round }
    #[inline]
    pub fn selected(&self) -> &Cert {
        match &self.body {
            Body::Long(x) => x.second.as_ref().unwrap_or(&x.first),
            Body::Short(x) => &x.first,
        }
    }
}

/// Another user of the drop code of the signed blocks, without a claim about the node.
#[inline(never)]
pub fn release(blocks: Vec<base::Signed>) { std::hint::black_box(&blocks); }

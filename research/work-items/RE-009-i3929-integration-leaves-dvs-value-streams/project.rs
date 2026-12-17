// MIT. Conditional projection of valid materialized #115 dvs ring records.
use node115_abci::abci_hash::{ReductionNode as Node, ReductionRow as Row,
    blake3_hash, encode_reduction_node, signature_tracker::PackedDateTime};
use std::io::{self, BufRead};
fn leaf(b: &[u8]) -> Node { Node::Leaf(blake3_hash(b)) }
fn branch(xs: impl IntoIterator<Item=(u64,Node)>) -> Node {
    Node::Nested(xs.into_iter().map(|(index,value)| Row{index,value}).collect())
}
/// Complete subtree [8,4] for the ring arm. Harness bounds, not native errors.
/// Head can be in either capacity interval: the native code subtracts once.
pub fn dvs_ring(slots: &[[u8;56]], head: usize, count: usize) -> Option<Node> {
    let cap=slots.len();
    if count>cap {return None;}
    let count_leaf=leaf(&(count as u64).to_le_bytes());
    if count==0 {return Some(branch([(2,count_leaf)]));}
    let first=if head>=cap {head-cap} else {head};
    if first>=cap {return None;}
    let mut streams:[Vec<u8>;5]=std::array::from_fn(|_| Vec::new());
    let n=count.min(cap-first);
    let mut any_time=false;
    for row in slots[first..first+n].iter().chain(slots[..count-n].iter()) {
        streams[0].extend_from_slice(&row[..20]);
        let date=i32::from_le_bytes(row[40..44].try_into().ok()?);
        let present=date!=0;
        if present {
            any_time=true;
            let time=PackedDateTime{date,
                secs:u32::from_le_bytes(row[44..48].try_into().ok()?),
                frac:u32::from_le_bytes(row[48..52].try_into().ok()?)};
            streams[1].extend_from_slice(&time.leaf_bytes());
        }
        streams[2].extend_from_slice(&u64::from(present).to_le_bytes());
        streams[3].extend_from_slice(&row[24..32]);
        streams[4].extend_from_slice(&row[32..40]);
    }
    let mut optional=Vec::new();
    if any_time {optional.push((0,leaf(&streams[1])));}
    optional.push((1,leaf(&streams[2])));
    Some(branch([(0,leaf(&streams[0])),
        (1,branch([(0,branch(optional)),(1,leaf(&streams[3])),(2,leaf(&streams[4]))])),
        (2,count_leaf)]))
}
fn main(){
    for line in io::stdin().lock().lines(){
        let line=line.unwrap(); let mut p=line.split_whitespace();
        let h:usize=p.next().unwrap().parse().unwrap();let n:usize=p.next().unwrap().parse().unwrap();
        let s=p.next().unwrap_or("");
        let b:Vec<u8>=(0..s.len()).step_by(2).map(|i|u8::from_str_radix(&s[i..i+2],16).unwrap()).collect();
        if b.len()%56!=0 {println!("invalid");continue;}
        let rows:Vec<[u8;56]>=b.chunks_exact(56).map(|b|b.try_into().unwrap()).collect();
        match dvs_ring(&rows,h,n){None=>println!("invalid"),Some(node)=>{
            let b=encode_reduction_node(&node).unwrap();
            println!("{} {}",b.iter().map(|x|format!("{x:02x}")).collect::<String>(),
                blake3_hash(&b).iter().map(|x|format!("{x:02x}")).collect::<String>());
        }}
    }
}

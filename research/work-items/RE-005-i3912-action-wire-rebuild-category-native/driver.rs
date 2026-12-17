#[path="candidate.rs"] mod candidate;
use candidate::{category, Category, Writer};
fn main() {
    use std::io::{self, Write};
    let mut output = io::BufWriter::new(io::stdout().lock());
    for mode in 0u8..=255 {
        for (tag,value) in [Category::Accelerated,Category::Constitutional,Category::Ecosystem,Category::Electoral].into_iter().enumerate() {
            for prefix in [0usize,1,7,31] {
                for spare in 0..=32 {
                    let mut writer=Writer { out: Vec::with_capacity(prefix+spare), config:[19,83,211], mode };
                    writer.out.resize(prefix,0x55);
                    let mut status=[0x0123456789abcdef,0xfedcba9876543210,0x55aa55aa55aa55aa];
                    let before_capacity=writer.out.capacity();
                    category(&mut status,&mut writer,value);
                    assert_eq!(writer.config,[19,83,211]); assert_eq!(writer.mode,mode);
                    assert!(writer.out.capacity()>=before_capacity);
                    output.write_all(&[mode,tag as u8,prefix as u8,spare as u8]).unwrap();
                    for n in status { output.write_all(&n.to_le_bytes()).unwrap(); }
                    output.write_all(&(writer.out.len() as u16).to_le_bytes()).unwrap();
                    output.write_all(&writer.out).unwrap();
                }
            }
        }
    }
}

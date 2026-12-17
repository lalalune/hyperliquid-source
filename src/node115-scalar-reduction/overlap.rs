/// Model the #115 data writes at byte offsets within one buffer.
/// Input and output span 32 bytes each. The optional four-byte overflow
/// destination is written last, even when it overlaps the result.
/// Returns None without writing if any range falls outside the buffer.
pub fn reduce_into(
    memory: &mut [u8],
    input: usize,
    output: usize,
    overflow: Option<usize>,
) -> Option<()> {
    memory.get(input..)?.get(..32)?;
    memory.get(output..)?.get(..32)?;
    if let Some(offset) = overflow {
        memory.get(offset..)?.get(..4)?;
    }

    // Assemble the big-endian input as seen by the four successive loads.
    let mut loaded = [0u8; 32];
    for (i, chunk) in loaded.rchunks_exact_mut(8).enumerate() {
        let start = input + (3 - i) * 8;
        chunk.copy_from_slice(&memory[start..start + 8]);
        if i < 3 {
            let dst = output + i * 8;
            for (byte, source) in memory[dst..dst + 8].iter_mut().zip(chunk.iter().rev()) {
                *byte = *source;
            }
        }
    }
    let reduced = node115_scalar_reduction::reduce_be(&loaded);
    for (chunk, limb) in memory[output..output + 32]
        .chunks_exact_mut(8)
        .zip(reduced.limbs)
    {
        chunk.copy_from_slice(&limb.to_le_bytes());
    }
    if let Some(offset) = overflow {
        memory[offset..offset + 4].copy_from_slice(&u32::from(reduced.overflow).to_le_bytes());
    }
    Some(())
}

use super::*;
use lu::background;
const NAME: &str = "evm_archive_block";



















pub async fn block(
    reader: BlockReader,
    height: u64,
    _context: impl Copy + Send,
) -> Result<Block, ReaderError>                                      {
    background(
        move || {
            reader
                .block(height)
                .map_err(|InvalidBlockHeight(n)| ReaderError::InvalidHeight(n))
        },
        &format!("{} BlockReader::block", NAME),
    )
    .await
    .map_err(ReaderError::Join)?
}

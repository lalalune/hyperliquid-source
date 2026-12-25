"""Re-use the pinned GPL/BSD Zstd compiler extraction via zstd43."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(sys.argv[2]).resolve().parent))
import objects43 as z

z.KIND = {
    'entropy_common': ['FSE_readNCount', 'FSE_readNCount_body_default'],
    'zdict': ['ZDICT_trainFromBuffer', 'ZDICT_finalizeDictionary', 'ZDICT_isError'],
    'fastcover': ['ZDICT_optimizeTrainFromBuffer_fastCover'],
    'zstd_compress': ['ZSTD_compress_usingCDict', 'ZSTD_compress_usingDict', 'ZSTD_createCDict',
                      'ZSTD_initCDict_internal', 'ZSTD_compress_insertDictionary', 'ZSTD_loadCEntropy',
                      'ZSTD_createCDict_advanced2', 'ZSTD_loadDictionaryContent'],
    'zstd_decompress': ['ZSTD_loadDEntropy'],
    'huf_decompress': ['HUF_readDTableX2_wksp','HUF_decompress1X_usingDTable','HUF_decompress4X_usingDTable'],
    'zstd_decompress_block': ['ZSTD_buildFSETable', 'ZSTD_decodeLiteralsBlock',
                              'ZSTD_decodeSeqHeaders', 'ZSTD_buildSeqTable.constprop.0'],
}
sys.stdout.buffer.write(z.encode(z.extract(Path(sys.argv[1]))))

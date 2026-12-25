"""Conditional layout from disjoint neighbors. No consumer or leaf bytes are available here."""
from extract import require


def predict(anchors, lengths, before_publication, after_height):
    # These packing choices come from earlier inspection of the target image.
    def end(key):
        item = anchors[key]
        return item['address'] + item['size']

    require(before_publication['start'] == end('before_pool') and
            before_publication['relative_slots'] == 84, 'intervening file name')
    require(after_height['size'] == lengths['marker'], 'following restore marker')
    positions = {
        'spawn': anchors['after_spawn']['address'] - lengths['spawn'],
        'quantity': end('before_quantity'),
        'bytecode': end('before_bytecode'),
        'publication': before_publication['start'] + before_publication['length'] + 1,
        'height': end('before_height'),
    }
    require(positions['bytecode'] + lengths['bytecode'] == anchors['after_bytecode']['address'],
            'bytecode gap')
    require(positions['height'] + lengths['height'] == after_height['start'] and
            after_height['start'] + lengths['marker'] == anchors['after_marker']['address'],
            'height and marker gap')
    return positions

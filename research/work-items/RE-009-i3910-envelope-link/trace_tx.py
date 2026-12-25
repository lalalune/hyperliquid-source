"""Capture actual linker address resolution and detach compiler model from the comparison."""
from pathlib import Path
import sys

from capture_tx import c, require, sha, write
from predict_tx import model


def trace(image, links):
    file_sha = sha(image.elf.data)
    by_address = {}
    for link in links:
        require(link['image_sha256'] == file_sha, 'ELF identity')
        for item in link['fields']:
            key = item['operand_target']
            va = int(key,16)
            where = image.section(va)
            dest = c.scan.field_name(image, va)
            require(dest == item['to'], 'operand resolution')
            if where in ('.plt','.got'):
                data = image.read(va, 8 if where == '.got' else 16).hex()
                by_address[key] = dict(section=where, raw=data, dest=dest)
    return by_address


def main():
    root = Path(sys.argv[1])
    folder = root/'evidence'
    data = c.read(folder,'links')
    bindings = {}
    for name, item in data.items():
        bindings[name] = trace(c.base.Link(root/name/'probe'), item['links'])
        print(name,'live GOT/PLT addresses',len(bindings[name]))
    write(folder,'bindings.json',bindings)
    write(folder,'compiler.json',model(data['vec3']['links']))


if __name__ == '__main__':
    main()

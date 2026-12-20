#!/usr/bin/env python3
"""Verify that every strong undefined symbol of an aarch64 LKM is covered by
the embedded `src/kallsyms.bin` table used by `src/ksu.zig`.

This mirrors the loader's `.symtab` scan + FNV-1a-64 lookup, without touching
the module.  It answers the question "will `patchSyms` report missing=0?"
before pushing the module to the device.

Usage:
  python3 tools/verify_ko.py [/path/to/ksu.ko] [--blob src/kallsyms.bin]

Exit status: 0 if all strong imports resolve, 1 otherwise.
"""
import argparse
import os
import struct
import sys

MAGIC = b"O3KL"
HEADER = struct.Struct("<4sIIQ")
FNV_OFFSET = 0xCBF29CE484222325
FNV_PRIME = 0x100000001B3
MASK64 = (1 << 64) - 1

EM_AARCH64 = 183
SHN_UNDEF = 0
STB_LOCAL = 0
STB_GLOBAL = 1
STB_WEAK = 2


def fnv1a64(name: str) -> int:
    h = FNV_OFFSET
    for b in name.encode("utf-8"):
        h ^= b
        h = (h * FNV_PRIME) & MASK64
    return h


class SymbolTable:
    def __init__(self, path: str):
        with open(path, "rb") as f:
            blob = f.read()
        if len(blob) < HEADER.size:
            raise SystemExit(f"{path}: truncated symbol table")
        magic, version, count, base = HEADER.unpack_from(blob, 0)
        if magic != MAGIC or version != 1:
            raise SystemExit(f"{path}: bad header (magic={magic!r} version={version})")
        need = HEADER.size + count * 12
        if len(blob) < need:
            raise SystemExit(f"{path}: truncated entries ({len(blob)} < {need})")
        self.count = count
        self.base = base
        self.hashes = struct.unpack_from(f"<{count}Q", blob, HEADER.size)
        self.offsets = struct.unpack_from(f"<{count}I", blob, HEADER.size + count * 8)
        self.hashes_set = set(self.hashes)

    def lookup(self, name: str):
        h = fnv1a64(name)
        if h not in self.hashes_set:
            return None
        # First occurrence; gen_kallsyms.py rejects collisions.
        i = self.hashes.index(h)
        return self.base + self.offsets[i]


def read_elf_sections(data: bytes):
    if len(data) < 0x40 or data[:4] != b"\x7fELF":
        raise SystemExit("not an ELF file")
    if data[4] != 2 or data[5] != 1:
        raise SystemExit("not a little-endian ELF64 file")
    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shentsize = struct.unpack_from("<H", data, 0x3A)[0]
    e_shnum = struct.unpack_from("<H", data, 0x3C)[0]
    e_shstrndx = struct.unpack_from("<H", data, 0x3E)[0]
    if e_shentsize < 64 or e_shoff + e_shnum * e_shentsize > len(data):
        raise SystemExit("bad section header table")
    secs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        secs.append(struct.unpack_from("<IIQQQQIIQQ", data, off))
    shstr = secs[e_shstrndx]
    names = data[shstr[4]:shstr[4] + shstr[5]]

    def name_at(o: int) -> str:
        end = names.find(b"\0", o)
        if end < 0:
            end = len(names)
        return names[o:end].decode("utf-8", "replace")

    return secs, name_at


def inspect_ko(path: str):
    with open(path, "rb") as f:
        data = f.read()
    machine = struct.unpack_from("<H", data, 0x12)[0]
    secs, name_at = read_elf_sections(data)

    symtab = None
    strtab = b""
    modinfo = b""
    versions = None
    for i, s in enumerate(secs):
        nm = name_at(s[0])
        if nm == ".symtab":
            symtab = s
            if s[6] < len(secs):
                st = secs[s[6]]
                strtab = data[st[4]:st[4] + st[5]]
        elif nm == ".modinfo":
            modinfo = data[s[4]:s[4] + s[5]]
        elif nm == "__versions":
            versions = s
    if symtab is None:
        raise SystemExit(f"{path}: no .symtab section")

    off, size = symtab[4], symtab[5]
    entries = []
    for p in range(off, off + size - 23, 24):
        st_name, st_info, _other, st_shndx, st_value, _st_size = struct.unpack_from(
            "<IBBHQQ", data, p
        )
        if st_shndx != SHN_UNDEF or st_name == 0:
            continue
        end = strtab.find(b"\0", st_name)
        if end < 0:
            end = len(strtab)
        name = strtab[st_name:end].decode("utf-8", "replace")
        entries.append((name, st_info >> 4))

    return machine, entries, modinfo, versions


def parse_modinfo(raw: bytes):
    out = {}
    for item in raw.split(b"\0"):
        if b"=" in item:
            k, v = item.split(b"=", 1)
            out[k.decode("utf-8", "replace")] = v.decode("utf-8", "replace")
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("ko", nargs="?", default="/data/local/tmp/ksu.ko")
    ap.add_argument("--blob", default=None,
                    help="path to kallsyms.bin (default: ../src/kallsyms.bin next to this script)")
    args = ap.parse_args()

    blob = args.blob
    if blob is None:
        blob = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "kallsyms.bin")
    table = SymbolTable(blob)
    machine, entries, modinfo_raw, versions = inspect_ko(args.ko)
    info = parse_modinfo(modinfo_raw)

    strong = [n for n, b in entries if b != STB_WEAK]
    weak = [n for n, b in entries if b == STB_WEAK]
    missing = [n for n in strong if table.lookup(n) is None]
    weak_missing = [n for n in weak if table.lookup(n) is None]

    print(f"module: {args.ko}")
    print(f"size: {os.path.getsize(args.ko)} bytes  e_machine: {machine}"
          + ("" if machine == EM_AARCH64 else "  (expected aarch64=183!)"))
    print(f"name: {info.get('name', '?')}  vermagic: {info.get('vermagic', '?')}")
    if versions is None:
        print("__versions: absent")
    else:
        print(f"__versions: present, size={versions[5]} bytes"
              + (" (empty: no CRC entries; kernel modversions check warns once and continues)"
                 if versions[5] == 0 else ""))
    print(f"symbol table: {table.count} entries, base={table.base:#x}")
    print(f"strong undefined: {len(strong)}  resolved: {len(strong) - len(missing)}  missing: {len(missing)}")
    print(f"weak undefined:   {len(weak)}  unresolved: {len(weak_missing)}")
    if missing:
        print("missing names:")
        for n in missing:
            print(f"  {n}")
        return 1
    print("OK: ksu.patchSyms will bind every strong import (missing=0)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

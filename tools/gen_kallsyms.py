#!/usr/bin/env python3
"""Generate the compact target-kernel symbol table used by the o3pe LKM loader.

The loader must resolve arbitrary undefined symbols of any compatible LKM
(official KernelSU or derivatives), not just a hard-coded 469-symbol table.
docs/kernel/syms.txt is the full kallsyms dump (link-time addresses, base
KERNEL_BASE) of the target kernel image.  We turn it into a sorted
FNV-1a-64-hash -> 32-bit-base-offset blob embedded into the Zig binary.

Blob layout (little endian):
  header:  magic "O3KL" (4), version u32 = 1, count u32, base u64  (20 bytes)
  hashes:  count * u64  (sorted ascending)
  offsets: count * u32  (addr - base, same order as hashes)

Usage: gen_kallsyms.py [syms.txt] [out.bin]
Defaults: kernel/syms.txt -> src/kallsyms.bin
"""
import os
import struct
import sys

MAGIC = b"O3KL"
VERSION = 1
KERNEL_BASE = 0xFFFFFFC080000000
HEADER = struct.Struct("<4sIIQ")
FNV_OFFSET = 0xCBF29CE484222325
FNV_PRIME = 0x100000001B3
MASK64 = (1 << 64) - 1


def fnv1a64(name: str) -> int:
    h = FNV_OFFSET
    for b in name.encode("utf-8"):
        h ^= b
        h = (h * FNV_PRIME) & MASK64
    return h


def load_symbols(path: str):
    # name -> (addr, type).  Prefer global (uppercase) symbols when a local
    # symbol of the same name exists (e.g. static functions in cold sections).
    table = {}
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            p = line.split()
            if len(p) < 3:
                continue
            try:
                addr = int(p[0], 16)
            except ValueError:
                continue
            typ, name = p[1], p[2]
            old = table.get(name)
            if old is None or (old[1].islower() and not typ.islower()):
                table[name] = (addr, typ)
    return table


def main():
    syms_path = sys.argv[1] if len(sys.argv) > 1 else "kernel/syms.txt"
    out_path = sys.argv[2] if len(sys.argv) > 2 else "src/kallsyms.bin"
    table = load_symbols(syms_path)
    entries = []
    seen_hash = {}
    for name, (addr, _typ) in table.items():
        off = addr - KERNEL_BASE
        if not (0 <= off < (1 << 32)):
            raise SystemExit(f"symbol out of 32-bit base range: {name} {addr:#x}")
        h = fnv1a64(name)
        if h in seen_hash:
            raise SystemExit(f"FNV-1a collision: {name} vs {seen_hash[h]}")
        seen_hash[h] = name
        entries.append((h, off))
    entries.sort()
    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
    with open(out_path, "wb") as f:
        f.write(HEADER.pack(MAGIC, VERSION, len(entries), KERNEL_BASE))
        f.write(b"".join(struct.pack("<Q", h) for h, _ in entries))
        f.write(b"".join(struct.pack("<I", off) for _, off in entries))
    print(f"kallsyms: {len(entries)} symbols -> {out_path} ({os.path.getsize(out_path)} bytes)")


if __name__ == "__main__":
    main()

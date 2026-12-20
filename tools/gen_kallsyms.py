#!/usr/bin/env python3
"""Generate the compact target-kernel symbol table used by the o3pe LKM loader.

The exploit's own addresses are hard-coded in target/profile files.  The only
runtime symbol lookup is rebinding the undefined symbols of the KernelSU LKM
(`ksu.zig`).  By default this script embeds every exported target-kernel
symbol (parsed from `__ksymtab_*`) plus a curated allow-list
(`tools/ksu_syms.txt`: the 469-symbol table of the 9romax target build
gc3cd730ba182 from exp61821s, the 7spro reference KernelSU variants, and the
lookup tests) — ~9,526 symbols / ~114 KB instead of the full 139,832-entry
~1.7 MB map.  `--no-exports` restricts to the allow-list only.

`kernel/syms.txt` is the full kernel symbol dump (link-time addresses).  The
link base is read from its `_text` entry, so a kernel rebuilt at another base
works without editing this script.  Each selected name becomes a sorted
FNV-1a-64 hash + 32-bit base offset entry.

Blob layout (little endian):
  header:  magic "O3KL" (4), version u32 = 1, count u32, base u64  (20 bytes)
  hashes:  count * u64  (sorted ascending)
  offsets: count * u32  (addr - base, same order as hashes)

Usage:
  gen_kallsyms.py [syms.txt] [out.bin]            # allow-list + all exports (default)
  gen_kallsyms.py --no-exports                    # allow-list only
  gen_kallsyms.py --ko assets/ksu.ko              # also include symbols from a .ko
  gen_kallsyms.py --symbols extra_names.txt       # also include a name list
  gen_kallsyms.py --all                           # embed the full kallsyms map

Defaults: kernel/syms.txt -> src/kallsyms.bin; allow-list tools/ksu_syms.txt
"""
import argparse
import os
import struct
import sys

MAGIC = b"O3KL"
VERSION = 1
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


def kernel_base_from(table):
    """Link base is `_text`; require the usual 2 MiB arm64 image alignment."""
    if "_text" not in table:
        raise SystemExit("symbol '_text' not found in syms (needed for KERNEL_BASE)")
    base = table["_text"][0]
    if base & 0x1FFFFF:
        raise SystemExit(f"_text {base:#x} is not 2 MiB aligned; unexpected kernel image base")
    return base


def load_exports(table):
    """Names exported by the kernel (`__ksymtab_<name>` markers in syms)."""
    out = set()
    for n in table:
        if n.startswith("__ksymtab_") and not n.startswith("__ksymtab_strings"):
            sym = n[len("__ksymtab_"):]
            if sym in table:
                out.add(sym)
    return out


def load_name_list(path: str):
    names = set()
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            names.add(line.split()[0])
    return names


def load_ko_undef(path: str):
    """Return strong SHN_UNDEF symbol names from an aarch64 ELF .symtab."""
    data = open(path, "rb").read()
    if len(data) < 0x40 or data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        raise SystemExit(f"not a little-endian ELF64 file: {path}")
    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shentsize = struct.unpack_from("<H", data, 0x3A)[0]
    e_shnum = struct.unpack_from("<H", data, 0x3C)[0]
    e_shstrndx = struct.unpack_from("<H", data, 0x3E)[0]
    sections = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sections.append(struct.unpack_from("<IIQQQQIIQQ", data, off))
    if not sections or e_shstrndx >= len(sections):
        raise SystemExit(f"no section headers in {path}")
    shstr = sections[e_shstrndx]

    def cstr(base, off):
        end = data.find(b"\0", base + off)
        if end < 0:
            end = len(data)
        return data[base + off:end].decode("utf-8", "replace")

    symtab = None
    strtab = None
    for s in sections:
        if cstr(shstr[4], s[0]) == ".symtab":
            symtab = s
            link = s[6]
            if link >= len(sections):
                raise SystemExit(f"bad .symtab sh_link in {path}")
            strtab = sections[link]
            break
    if symtab is None:
        raise SystemExit(f"no .symtab (stripped?) in {path}")
    names = set()
    sdata = data[symtab[4]:symtab[4] + symtab[5]]
    strdata = data[strtab[4]:strtab[4] + strtab[5]]
    for off in range(0, len(sdata) - 23, 24):
        st_name, st_info, _other, st_shndx, _value, _size = struct.unpack_from("<IBBHQQ", sdata, off)
        if st_shndx != 0 or st_name == 0:
            continue
        if (st_info >> 4) == 2:  # STB_WEAK: left to the kernel resolver
            continue
        end = strdata.find(b"\0", st_name)
        if end < 0:
            end = len(strdata)
        names.add(strdata[st_name:end].decode("utf-8", "replace"))
    return names


def main():
    ap = argparse.ArgumentParser(description="Generate src/kallsyms.bin")
    ap.add_argument("syms_path", nargs="?", default="kernel/syms.txt")
    ap.add_argument("out_path", nargs="?", default="src/kallsyms.bin")
    ap.add_argument("--ko", action="append", default=[], help="add strong undefined symbols of an LKM")
    ap.add_argument("--symbols", action="append", default=[], help="add symbol names from a text file")
    ap.add_argument("--no-exports", action="store_true", help="do not include __ksymtab_* exports")
    ap.add_argument("--all", action="store_true", help="embed every symbol from syms_path")
    args = ap.parse_args()

    table = load_symbols(args.syms_path)
    kernel_base = kernel_base_from(table)
    if args.all:
        selected = set(table)
    else:
        selected = set()
        if not args.no_exports:
            selected |= load_exports(table)
        script_dir = os.path.dirname(os.path.abspath(__file__))
        default_list = os.path.join(script_dir, "ksu_syms.txt")
        if os.path.exists(default_list):
            selected |= load_name_list(default_list)
        for p in args.symbols:
            selected |= load_name_list(p)
        for p in args.ko:
            selected |= load_ko_undef(p)
        missing = sorted(n for n in selected if n not in table)
        if missing:
            raise SystemExit(
                "symbols missing from target syms: " + ", ".join(missing[:10])
                + (f" (+{len(missing) - 10} more)" if len(missing) > 10 else "")
            )

    entries = []
    seen_hash = {}
    for name in sorted(selected):
        addr, _typ = table[name]
        off = addr - kernel_base
        if not (0 <= off < (1 << 32)):
            raise SystemExit(f"symbol out of 32-bit base range: {name} {addr:#x} (base {kernel_base:#x})")
        h = fnv1a64(name)
        if h in seen_hash:
            raise SystemExit(f"FNV-1a collision: {name} vs {seen_hash[h]}")
        seen_hash[h] = name
        entries.append((h, off))
    entries.sort()
    os.makedirs(os.path.dirname(args.out_path) or ".", exist_ok=True)
    with open(args.out_path, "wb") as f:
        f.write(HEADER.pack(MAGIC, VERSION, len(entries), kernel_base))
        f.write(b"".join(struct.pack("<Q", h) for h, _ in entries))
        f.write(b"".join(struct.pack("<I", off) for _, off in entries))
    print(f"kallsyms: {len(entries)} symbols -> {args.out_path} ({os.path.getsize(args.out_path)} bytes)")


if __name__ == "__main__":
    main()

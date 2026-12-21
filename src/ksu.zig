//! Self-contained generic LKM loader (official KernelSU or derivatives).
//!
//! The kernel's own module loader would need a matching vermagic/CRC/signature
//! and only resolves exported symbols.  Instead, every non-weak `SHN_UNDEF`
//! symbol in the module's `.symtab` is looked up by name in the compact
//! target-kernel symbol map (`kallsyms.lookup`) and rebound to `SHN_ABS` with
//! its runtime address (`link_addr + slide`).  The patched image is written
//! to a memfd and loaded with `finit_module`.
//!
//! The embedded map covers every exported target-kernel symbol plus the
//! 469-symbol 9romax target table, all 247 imports of the current 9romax
//! LKM (`android17-6.18-kg5_kernelsu.ko`) and the 7spro reference variants
//! (`tools/ksu_syms.txt`, ~114 KB blob).  Check coverage with
//! `tools/verify_ko.py <module.ko>`; for a new LKM run
//! `tools/gen_kallsyms.py --ko <module.ko>` to regenerate `kallsyms.bin`
//! (`--no-exports` gives a ~6 KB allow-list build; `--all` embeds every
//! kernel symbol when unrestricted compatibility is needed).

const std = @import("std");
const sys = @import("sys.zig");
const log = @import("log.zig");
const kallsyms = @import("kallsyms.zig");

const EHDR_SHNUM = 0x3c;
const EHDR_SHSTRNDX = 0x3e;
const EHDR_SHOFF = 0x28;
const EHDR_SHENTSIZE = 0x3a;

const SH_NAME = 0x0;
const SH_OFFSET = 0x18;
const SH_SIZE = 0x20;
const SH_LINK = 0x28;

const SYM_SIZE = 24;
const SYM_NAME = 0x0;
const SYM_INFO = 0x4;
const SYM_SHNDX = 0x6;
const SYM_VALUE = 0x8;

const SHN_UNDEF: u16 = 0;
const SHN_ABS: u16 = 0xfff1;
const STB_WEAK: u8 = 2;

const EM_AARCH64: u16 = 183;
const MAX_MISSING_LOGGED = 4;

const MAX_MODULE_SIZE: u64 = 64 * 1024 * 1024;

pub const LoadStats = struct {
    bound: u32 = 0,
    missing: u32 = 0,
    size: usize = 0,
};

fn u16At(b: []const u8, off: usize) u16 {
    return std.mem.readInt(u16, b[off..][0..2], .little);
}
fn u32At(b: []const u8, off: usize) u32 {
    return std.mem.readInt(u32, b[off..][0..4], .little);
}
fn u64At(b: []const u8, off: usize) u64 {
    return std.mem.readInt(u64, b[off..][0..8], .little);
}
fn put16(b: []u8, off: usize, v: u16) void {
    std.mem.writeInt(u16, b[off..][0..2], v, .little);
}
fn put64(b: []u8, off: usize, v: u64) void {
    std.mem.writeInt(u64, b[off..][0..8], v, .little);
}

fn cstrAt(buf: []const u8, off: usize) []const u8 {
    if (off >= buf.len) return "";
    const rest = buf[off..];
    const end = std.mem.indexOfScalar(u8, rest, 0) orelse rest.len;
    return rest[0..end];
}

/// Human-readable name of an ELF e_machine value (for diagnostics).
fn machineName(machine: u16) []const u8 {
    return switch (machine) {
        62 => "x86_64",
        183 => "aarch64",
        40 => "arm",
        243 => "riscv",
        3 => "x86",
        else => "other",
    };
}

/// Rewrite `.symtab` in place.  `buf` is the whole module image.
/// Weak undefined symbols are left for the kernel; any strong missing symbol
/// is an error (the module references a symbol absent from this kernel).
fn fits(buf_len: usize, off: usize, size: usize) bool {
    return off <= buf_len and size <= buf_len - off;
}

pub fn patchSyms(buf: []u8, slide: u64) !LoadStats {
    var st = LoadStats{};
    if (buf.len < 0x40 or buf[0] != 0x7f or buf[1] != 'E' or buf[2] != 'L' or buf[3] != 'F') {
        return error.InvalidElf;
    }
    // The kernel loader rejects a module built for another CPU architecture
    // before symbol resolution; report it clearly instead of listing dozens
    // of "missing" arch-specific symbols.
    const machine = u16At(buf, 0x12);
    if (machine != EM_AARCH64) {
        log.eprint("[-] KSU_ARCH_MISMATCH module={s} host=aarch64\n", .{machineName(machine)});
        return error.WrongArch;
    }

    const shoff: usize = @intCast(u64At(buf, EHDR_SHOFF));
    const shentsize: usize = u16At(buf, EHDR_SHENTSIZE);
    const shnum: usize = u16At(buf, EHDR_SHNUM);
    const shstrndx: usize = u16At(buf, EHDR_SHSTRNDX);
    // Validate the section header table with subtraction-based bounds so a
    // malformed module cannot wrap the addition and cause an OOB read in the
    // post-hazard process (ReleaseSmall compiles without runtime checks).
    if (shentsize < 0x40 or shnum == 0 or shstrndx >= shnum) return error.InvalidElf;
    if (!fits(buf.len, shoff, shnum * shentsize)) return error.InvalidElf;
    const shstr_entry = shoff + shstrndx * shentsize;
    const shstr_off: usize = @intCast(u64At(buf, shstr_entry + SH_OFFSET));
    if (shstr_off >= buf.len) return error.InvalidElf;

    var symtab_off: usize = 0;
    var symtab_size: usize = 0;
    var strtab_off: usize = 0;
    var i: usize = 0;
    while (i < shnum) : (i += 1) {
        const sh = shoff + i * shentsize;
        const name = cstrAt(buf, shstr_off + u32At(buf, sh + SH_NAME));
        if (std.mem.eql(u8, name, ".symtab")) {
            symtab_off = @intCast(u64At(buf, sh + SH_OFFSET));
            symtab_size = @intCast(u64At(buf, sh + SH_SIZE));
            const link = u32At(buf, sh + SH_LINK);
            if (link >= shnum) return error.InvalidElf;
            const link_entry = shoff + link * shentsize;
            strtab_off = @intCast(u64At(buf, link_entry + SH_OFFSET));
            break;
        }
    }
    if (symtab_off == 0 or symtab_size == 0) return error.InvalidElf;
    if (!fits(buf.len, symtab_off, symtab_size) or strtab_off >= buf.len) return error.InvalidElf;

    var missing_names: [MAX_MISSING_LOGGED][]const u8 = @splat("");
    var off = symtab_off;
    const end = symtab_off + symtab_size;
    while (off + SYM_SIZE <= end) : (off += SYM_SIZE) {
        if (u16At(buf, off + SYM_SHNDX) != SHN_UNDEF) continue;
        const name_idx = u32At(buf, off + SYM_NAME);
        if (name_idx == 0) continue;
        const name = cstrAt(buf, strtab_off + name_idx);

        if (kallsyms.lookup(name)) |link_addr| {
            put16(buf, off + SYM_SHNDX, SHN_ABS);
            put64(buf, off + SYM_VALUE, link_addr +% slide);
            st.bound += 1;
        } else if ((buf[off + SYM_INFO] >> 4) == STB_WEAK) {
            // Optional symbol; leave SHN_UNDEF for the kernel resolver.
        } else {
            if (st.missing < MAX_MISSING_LOGGED) missing_names[st.missing] = name;
            st.missing += 1;
        }
    }
    if (st.missing != 0) {
        log.eprint("[-] KSU_SYMS missing={d} bound={d} names={s}", .{ st.missing, st.bound, missing_names[0] });
        var k: usize = 1;
        while (k < @min(st.missing, MAX_MISSING_LOGGED)) : (k += 1) {
            log.eprint(",{s}", .{missing_names[k]});
        }
        log.eprint("\n", .{});
        return error.MissingSymbols;
    }
    return st;
}

/// Read, rebind symbols and load `ko_path` with `params` (e.g. "allow_shell=1").
/// Returns `error.AlreadyExists` (from finit_module EEXIST) if a module with
/// the same name is already loaded.
pub fn loadFile(ko_path: [*:0]const u8, slide: u64, params: [*:0]const u8) !LoadStats {
    const size_u64 = try sys.fileSize(ko_path);
    if (size_u64 == 0) return error.EmptyModule;
    if (size_u64 > MAX_MODULE_SIZE) return error.ModuleTooLarge;
    const size: usize = @intCast(size_u64);

    const map = try sys.mmapAnon(size);
    defer sys.munmap(map, size);

    const fd = try sys.open(ko_path, sys.O_RDONLY, 0);
    defer sys.close(fd);
    var got: usize = 0;
    while (got < size) {
        const n = try sys.read(fd, map[got..size]);
        if (n == 0) break;
        got += n;
    }
    if (got != size) return error.ShortRead;

    var stats = try patchSyms(map[0..size], slide);
    stats.size = size;

    const mfd = try sys.memfdCreate("ksu", 0);
    defer sys.close(mfd);
    try sys.writeAll(mfd, map[0..size]);
    try sys.finitModule(mfd, params, 0);
    return stats;
}

/// /proc/modules contains a line starting with "kernelsu " when live.
pub fn moduleLive() bool {
    var buf: [8192]u8 = undefined;
    const text = sys.readFile("/proc/modules", &buf) catch return false;
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        if (std.mem.startsWith(u8, line, "kernelsu ")) return true;
    }
    return false;
}

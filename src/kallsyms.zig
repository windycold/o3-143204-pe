//! Compact curated target-kernel symbol lookup used by the generic LKM loader.
//!
//! Only the symbols imported by supported KernelSU LKMs (plus lookup tests)
//! are embedded (`tools/ksu_syms.txt` -> `kallsyms.bin`, ~271 entries / ~3 KB)
//! instead of the full 139,832-symbol map (~1.7 MB).  Regenerate for another
//! LKM with `tools/gen_kallsyms.py --ko <module.ko>` or `--all` for the full
//! kernel kallsyms map.

const std = @import("std");
const addrs = @import("kernel_addrs.zig");

const blob = @embedFile("kallsyms.bin");
const header_len = 20;

comptime {
    if (blob.len < header_len) @compileError("kallsyms.bin truncated");
    if (!std.mem.eql(u8, blob[0..4], "O3KL")) @compileError("kallsyms.bin bad magic");
}

pub const count: usize = std.mem.readInt(u32, blob[8..12], .little);
pub const kernel_base: u64 = std.mem.readInt(u64, blob[12..20], .little);

const hashes_off = header_len;
const offsets_off = header_len + count * 8;

fn hashName(name: []const u8) u64 {
    var h: u64 = 0xcbf29ce484222325;
    for (name) |c| {
        h ^= c;
        h *%= 0x100000001b3;
    }
    return h;
}

/// Link-time address of a kernel symbol (before adding the KASLR slide).
pub fn lookup(name: []const u8) ?u64 {
    const h = hashName(name);
    var lo: usize = 0;
    var hi: usize = count;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        const at = hashes_off + mid * 8;
        const got = std.mem.readInt(u64, blob[at..][0..8], .little);
        if (got < h) {
            lo = mid + 1;
        } else if (got > h) {
            hi = mid;
        } else {
            const off = std.mem.readInt(u32, blob[offsets_off + mid * 4 ..][0..4], .little);
            return kernel_base + off;
        }
    }
    return null;
}

test "curated kallsyms table stays small and resolves known target addresses" {
    // Guard against accidentally re-embedding the full 139,832-symbol map.
    try std.testing.expect(count >= 250 and count <= 4096);
    try std.testing.expectEqual(addrs.KERNEL_BASE, lookup("_text").?);
    try std.testing.expectEqual(addrs.SOCK_RFREE, lookup("sock_rfree").?);
    try std.testing.expectEqual(addrs.SELINUX_STATE, lookup("selinux_state").?);
    try std.testing.expect(lookup("prepare_creds") != null);
    try std.testing.expect(lookup("__arm64_sys_close") != null);
    // Regression: all supported KernelSU variants must resolve; these three
    // are imported by the reference kernelsu-violin.ko build.
    try std.testing.expect(lookup("anon_inode_getfd") != null);
    try std.testing.expect(lookup("fsnotify_destroy_group") != null);
    try std.testing.expect(lookup("mutex_trylock") != null);
    try std.testing.expect(lookup("definitely_not_a_kernel_symbol") == null);
}

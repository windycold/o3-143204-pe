const std = @import("std");
const ksu = @import("ksu.zig");
const kallsyms = @import("kallsyms.zig");
const addrs = @import("kernel_addrs.zig");

fn w16(b: []u8, o: usize, v: u16) void {
    std.mem.writeInt(u16, b[o..][0..2], v, .little);
}
fn w32(b: []u8, o: usize, v: u32) void {
    std.mem.writeInt(u32, b[o..][0..4], v, .little);
}
fn w64(b: []u8, o: usize, v: u64) void {
    std.mem.writeInt(u64, b[o..][0..8], v, .little);
}

const Fixture = struct {
    buf: [1024]u8 = @splat(0),
    s1: usize,
    s2: usize,
    s3: usize,
};

/// Build a minimal ELF64 with three undefined symbols and a .symtab.
fn makeFixture() Fixture {
    var f = Fixture{ .s1 = 0, .s2 = 0, .s3 = 0 };
    const buf = &f.buf;
    buf[0] = 0x7f;
    buf[1] = 'E';
    buf[2] = 'L';
    buf[3] = 'F';
    buf[4] = 2;
    buf[5] = 1;
    buf[0x12] = 183; // e_machine = EM_AARCH64
    buf[0x13] = 0;
    const sym_off: usize = 64;
    const sym_size: usize = 4 * 24;
    const str_off: usize = sym_off + sym_size;
    const strtab = "\x00sock_rfree\x00prepare_creds\x00not_a_symbol\x00";
    @memcpy(buf[str_off..][0..strtab.len], strtab);
    const shstr_off: usize = str_off + 64;
    const shstr = "\x00.symtab\x00.strtab\x00.shstrtab\x00";
    @memcpy(buf[shstr_off..][0..shstr.len], shstr);
    const sh_off: usize = 512;

    w64(buf, 0x28, sh_off);
    w16(buf, 0x3a, 64);
    w16(buf, 0x3c, 4);
    w16(buf, 0x3e, 3);

    var sh = sh_off + 64;
    w32(buf, sh + 0, 1);
    w64(buf, sh + 0x18, sym_off);
    w64(buf, sh + 0x20, sym_size);
    w32(buf, sh + 0x28, 2);
    sh += 64;
    w32(buf, sh + 0, 9);
    w64(buf, sh + 0x18, str_off);
    w64(buf, sh + 0x20, strtab.len);
    sh += 64;
    w32(buf, sh + 0, 17);
    w64(buf, sh + 0x18, shstr_off);
    w64(buf, sh + 0x20, shstr.len);

    // symbol 1: strong undef "sock_rfree"
    f.s1 = sym_off + 24;
    w32(buf, f.s1, 1);
    w16(buf, f.s1 + 6, 0);
    // symbol 2: strong undef "prepare_creds"
    f.s2 = sym_off + 48;
    w32(buf, f.s2, 1 + "sock_rfree".len + 1);
    w16(buf, f.s2 + 6, 0);
    // symbol 3: strong undef "not_a_symbol"
    f.s3 = sym_off + 72;
    w32(buf, f.s3, 1 + "sock_rfree".len + 1 + "prepare_creds".len + 1);
    w16(buf, f.s3 + 6, 0);
    return f;
}

test "patchSyms rebinds kernel symbols from the curated kallsyms map" {
    var f = makeFixture();
    const buf = &f.buf;
    const slide: u64 = 0x100000;
    // Hide the unknown symbol behind weak binding so the patch completes.
    buf[f.s3 + 4] = 2 << 4;
    const st = try ksu.patchSyms(buf, slide);
    try std.testing.expectEqual(@as(u32, 2), st.bound);
    try std.testing.expectEqual(@as(u32, 0), st.missing);
    try std.testing.expectEqual(@as(u16, 0xfff1), std.mem.readInt(u16, buf[f.s1 + 6 ..][0..2], .little));
    const want1 = kallsyms.lookup("sock_rfree").? + slide;
    try std.testing.expectEqual(want1, std.mem.readInt(u64, buf[f.s1 + 8 ..][0..8], .little));
    try std.testing.expectEqual(addrs.SOCK_RFREE + slide, want1);
    const want2 = kallsyms.lookup("prepare_creds").? + slide;
    try std.testing.expectEqual(want2, std.mem.readInt(u64, buf[f.s2 + 8 ..][0..8], .little));
    // weak undefined symbol stays SHN_UNDEF for the kernel resolver
    try std.testing.expectEqual(@as(u16, 0), std.mem.readInt(u16, buf[f.s3 + 6 ..][0..2], .little));
}

test "patchSyms reports missing strong symbols" {
    var f = makeFixture();
    try std.testing.expectError(error.MissingSymbols, ksu.patchSyms(&f.buf, 0));
}

test "patchSyms rejects non-ELF input" {
    var buf: [64]u8 = @splat(0);
    try std.testing.expectError(error.InvalidElf, ksu.patchSyms(&buf, 0));
}

test "patchSyms rejects a module for another architecture" {
    var f = makeFixture();
    f.buf[0x12] = 62; // x86_64
    f.buf[0x13] = 0;
    try std.testing.expectError(error.WrongArch, ksu.patchSyms(&f.buf, 0));
}

test "patchSyms rejects malformed section headers without OOB access" {
    var f = makeFixture();
    // overflowing shoff + shnum*shentsize must not pass the bounds check
    w64(&f.buf, 0x28, 0xfffffffffffffff0);
    try std.testing.expectError(error.InvalidElf, ksu.patchSyms(&f.buf, 0));
    f = makeFixture();
    w16(&f.buf, 0x3e, 0xffff); // e_shstrndx outside table
    try std.testing.expectError(error.InvalidElf, ksu.patchSyms(&f.buf, 0));
    f = makeFixture();
    w64(&f.buf, 512 + 64 + 0x18, 0xffffffffffffffff); // .symtab sh_offset
    try std.testing.expectError(error.InvalidElf, ksu.patchSyms(&f.buf, 0));
}

//! Tiny printf-style logging on top of the raw write syscall.

const std = @import("std");
const sys = @import("sys.zig");

fn emit(fd: i32, comptime fmt: []const u8, args: anytype) void {
    var buf: [2048]u8 = undefined;
    const s = std.fmt.bufPrint(&buf, fmt, args) catch return;
    _ = sys.write(fd, s) catch {};
    // Flush redirected log files immediately: f2fs recovers to its last
    // checkpoint after a panic, so un-fsynced lines (including the ones right
    // before a crash) would otherwise be lost.  Harmless on a pipe/tty.
    _ = std.os.linux.syscall1(.fsync, @as(u32, @bitCast(fd)));
}

/// Unconditional stdout line.
pub fn print(comptime fmt: []const u8, args: anytype) void {
    emit(1, fmt, args);
}

/// Unconditional stderr line.
pub fn eprint(comptime fmt: []const u8, args: anytype) void {
    emit(2, fmt, args);
}

/// Machine-readable event line for the launcher app / automation:
///   O3PE_EVT v=1 <key=value ...>\n
/// The protocol is append-only: `kind=start|phase|result|exit`.  Values must
/// stay on one line; `reason=` is always the last field (free-form text).
pub fn event(comptime fmt: []const u8, args: anytype) void {
    emit(1, "O3PE_EVT v=1 " ++ fmt ++ "\n", args);
}

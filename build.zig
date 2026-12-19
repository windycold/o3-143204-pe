const std = @import("std");

pub fn build(b: *std.Build) void {
    // Default to the device target (aarch64 Android userland, static).
    const target = b.standardTargetOptions(.{
        .default_target = .{
            .cpu_arch = .aarch64,
            .os_tag = .linux,
        },
    });
    const optimize = b.standardOptimizeOption(.{
        .preferred_optimize_mode = .ReleaseSmall,
    });

    // CVE-2026-143204 chain.
    const xring = b.addExecutable(.{
        .name = "o3pe",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/root.zig"),
            .target = target,
            .optimize = optimize,
            .strip = true,
            .single_threaded = false,
        }),
    });
    b.installArtifact(xring);

    // Unit tests run on the host: ELF symtab rewriter, trace parser,
    // filter builder, slide validation and fake skb layout.
    const test_step = b.step("test", "Run host unit tests");
    for ([_][]const u8{ "src/ksu_test.zig", "src/xr_test.zig" }) |f| {
        const t = b.addTest(.{
            .root_module = b.createModule(.{
                .root_source_file = b.path(f),
                .target = b.graph.host,
                .optimize = .Debug,
            }),
        });
        const run = b.addRunArtifact(t);
        test_step.dependOn(&run.step);
    }
}

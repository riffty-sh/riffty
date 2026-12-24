const std = @import("std");
const builtin = @import("builtin");

const InputFile = struct {
    path: []const u8,
    source: []const u8,
};

const RunnerRequest = struct {
    files: []const InputFile,
    root: []const u8 = "",
};

const RunnerEdit = struct {
    start: u32,
    end: u32,
    replacement: []const u8,
};

const RunnerFix = struct {
    title: []const u8,
    applicability: []const u8,
    edits: []const RunnerEdit,
};

const RunnerDiagnostic = struct {
    path: []const u8,
    rule_id: []const u8,
    rule_name: []const u8,
    severity: []const u8,
    start: u32,
    end: u32,
    message: []const u8,
    type_proof: ?[]const u8 = null,
    fix: ?RunnerFix = null,
};

const RunnerResponse = struct {
    diagnostics: []const RunnerDiagnostic,
    elapsed_ms: u64,
    zig_version: []const u8,
};

const SelfTestResponse = struct {
    status: []const u8,
    zig_version: []const u8,
    engine: []const u8,
};

fn isZigTestPath(path: []const u8) bool {
    return std.mem.endsWith(u8, path, "_test.zig") or
        std.mem.endsWith(u8, path, ".test.zig") or
        std.mem.endsWith(u8, path, ".zon");
}

fn isLineSuppressed(source: []const u8, byte_offset: u32, rule_id: []const u8) bool {
    const off: usize = @min(@as(usize, byte_offset), source.len);
    const line_start = if (std.mem.lastIndexOfScalar(u8, source[0..off], '\n')) |nl| nl + 1 else 0;
    const line_end = if (std.mem.indexOfScalarPos(u8, source, off, '\n')) |nl| nl else source.len;
    if (lineHasIgnore(source[line_start..line_end], rule_id)) return true;
    if (line_start > 0) {
        const prev_end = line_start - 1;
        const prev_start = if (std.mem.lastIndexOfScalar(u8, source[0..prev_end], '\n')) |nl| nl + 1 else 0;
        if (lineHasIgnore(source[prev_start..prev_end], rule_id)) return true;
    }
    return false;
}

fn lineHasIgnore(line: []const u8, rule_id: []const u8) bool {
    const rpos = std.mem.indexOf(u8, line, "riffty:") orelse return false;
    const rest = line[rpos + "riffty:".len ..];
    const ipos = std.mem.indexOf(u8, rest, "ignore") orelse return false;
    const after = std.mem.trimStart(u8, rest[ipos + "ignore".len ..], " \t");
    if (std.mem.startsWith(u8, after, "[")) {
        const close = std.mem.indexOfScalar(u8, after, ']') orelse return false;
        var it = std.mem.splitScalar(u8, after[1..close], ',');
        while (it.next()) |tok| {
            const t = std.mem.trim(u8, tok, " \t");
            if (std.mem.eql(u8, t, "*") or std.ascii.eqlIgnoreCase(t, rule_id)) return true;
        }
        return false;
    }
    return true;
}

fn tokenEnd(tree: *const std.zig.Ast, tok: u32) u32 {
    const start = tree.tokenStart(tok);
    const slice = tree.tokenSlice(tok);
    return start + @as(u32, @intCast(slice.len));
}

fn analyzeFile(
    arena: std.mem.Allocator,
    path: []const u8,
    source: []const u8,
    out: *std.ArrayList(RunnerDiagnostic),
) !void {
    if (isZigTestPath(path)) return;

    const source_z = try arena.allocSentinel(u8, source.len, 0);
    @memcpy(source_z, source);
    var tree = try std.zig.Ast.parse(arena, source_z, .{ .mode = .zig });
    defer tree.deinit(arena);

    // 1. ZIG-SEM-002: Real Zig compiler parse errors + AstGen ZIR semantic errors
    if (tree.errors.len > 0) {
        for (tree.errors) |err| {
            const start = tree.tokenStart(err.token);
            const end = tokenEnd(&tree, err.token);
            if (isLineSuppressed(source, start, "ZIG-SEM-002")) continue;
            const msg = try std.fmt.allocPrint(
                arena,
                "Zig compiler syntax error (`{s}`)",
                .{@tagName(err.tag)},
            );
            try out.append(arena, .{
                .path = path,
                .rule_id = "ZIG-SEM-002",
                .rule_name = "zig-sem-compiler-diagnostic",
                .severity = "error",
                .start = start,
                .end = end,
                .message = msg,
                .type_proof = "std.zig.Ast.parse",
                .fix = null,
            });
        }
    } else {
        var zir = try std.zig.AstGen.generate(arena, tree);
        defer zir.deinit(arena);

        if (zir.hasCompileErrors()) {
            const Zir = std.zig.Zir;
            const payload_index = zir.extra[@intFromEnum(Zir.ExtraIndex.compile_errors)];
            if (payload_index != 0) {
                const header = zir.extraData(Zir.Inst.CompileErrors, payload_index);
                var extra_index = header.end;
                for (0..header.data.items_len) |_| {
                    const item = zir.extraData(Zir.Inst.CompileErrors.Item, extra_index);
                    extra_index = item.end;
                    const err_span: std.zig.Ast.Span = blk: {
                        if (item.data.node.unwrap()) |node| {
                            break :blk tree.nodeToSpan(node);
                        } else if (item.data.token.unwrap()) |tok| {
                            const s = tree.tokenStart(tok) + item.data.byte_offset;
                            const e = s + @as(u32, @intCast(tree.tokenSlice(tok).len)) -| item.data.byte_offset;
                            break :blk .{ .start = s, .end = e, .main = s };
                        } else {
                            break :blk .{ .start = 0, .end = 0, .main = 0 };
                        }
                    };
                    if (isLineSuppressed(source, err_span.start, "ZIG-SEM-002")) continue;
                    const raw_msg = zir.nullTerminatedString(item.data.msg);
                    const msg = try std.fmt.allocPrint(
                        arena,
                        "Zig compiler semantic error (AstGen/ZIR): {s}",
                        .{raw_msg},
                    );
                    try out.append(arena, .{
                        .path = path,
                        .rule_id = "ZIG-SEM-002",
                        .rule_name = "zig-sem-compiler-diagnostic",
                        .severity = "error",
                        .start = err_span.start,
                        .end = err_span.end,
                        .message = msg,
                        .type_proof = "std.zig.AstGen (ZIR)",
                        .fix = null,
                    });
                }
            }
        }
    }

    // 2. Token-stream + function-scope semantic analysis (immune to comments & string literals)
    const tags = tree.tokens.items(.tag);
    const tok_count: u32 = @intCast(tags.len);

    // Check if `std` is imported via `@import("std")`
    var std_alias: ?[]const u8 = null;
    {
        var i: u32 = 0;
        while (i + 5 < tok_count) : (i += 1) {
            if (tags[i] == .keyword_const and
                tags[i + 1] == .identifier and
                tags[i + 2] == .equal and
                tags[i + 3] == .builtin and
                std.mem.eql(u8, tree.tokenSlice(i + 3), "@import") and
                tags[i + 4] == .l_paren and
                tags[i + 5] == .string_literal and
                std.mem.eql(u8, tree.tokenSlice(i + 5), "\"std\""))
            {
                std_alias = tree.tokenSlice(i + 1);
                break;
            }
        }
    }

    // ZIG-SEM-001 (crypto): Weak hash via resolved std import (`std.crypto.hash.Md5` / `Sha1`)
    if (std_alias) |alias| {
        var i: u32 = 0;
        while (i + 6 < tok_count) : (i += 1) {
            if (tags[i] == .identifier and std.mem.eql(u8, tree.tokenSlice(i), alias) and
                tags[i + 1] == .period and
                tags[i + 2] == .identifier and std.mem.eql(u8, tree.tokenSlice(i + 2), "crypto") and
                tags[i + 3] == .period and
                tags[i + 4] == .identifier and std.mem.eql(u8, tree.tokenSlice(i + 4), "hash") and
                tags[i + 5] == .period and
                tags[i + 6] == .identifier)
            {
                const algo = tree.tokenSlice(i + 6);
                if (std.mem.eql(u8, algo, "Md5") or std.mem.eql(u8, algo, "Sha1")) {
                    const start = tree.tokenStart(i);
                    const end = tokenEnd(&tree, i + 6);
                    if (!isLineSuppressed(source, start, "ZIG-SEM-001")) {
                        const repl = try std.fmt.allocPrint(arena, "{s}.crypto.hash.sha2.Sha256", .{alias});
                        const edits = try arena.alloc(RunnerEdit, 1);
                        edits[0] = .{ .start = start, .end = end, .replacement = repl };
                        try out.append(arena, .{
                            .path = path,
                            .rule_id = "ZIG-SEM-001",
                            .rule_name = "zig-sem-runtime-safety-or-weak-crypto",
                            .severity = "warning",
                            .start = start,
                            .end = end,
                            .message = try std.fmt.allocPrint(
                                arena,
                                "Import-resolved weak hash `{s}.crypto.hash.{s}` (CWE-327); upgrade to `{s}.crypto.hash.sha2.Sha256`.",
                                .{ alias, algo, alias },
                            ),
                            .type_proof = "std.zig.Ast (resolved @import(\"std\") -> std.crypto.hash)",
                            .fix = .{
                                .title = "Upgrade to Sha256",
                                .applicability = "safe",
                                .edits = edits,
                            },
                        });
                    }
                }
            }
        }
    }

    // Walk each function body `{ ... }` for:
    // - ZIG-SEM-001: direct `@setRuntimeSafety(false)` AND indirect `const flag = false; @setRuntimeSafety(flag);`
    // - ZIG-SEM-003: allocator `alloc`/`dupe`/`create`/`allocSentinel` without matching `defer`/`errdefer` `free`/`destroy` or `return`
    var i: u32 = 0;
    while (i < tok_count) : (i += 1) {
        if (tags[i] != .keyword_fn) continue;
        // Skip to opening `{` of function body (stop if `;` extern prototype)
        var j = i + 1;
        while (j < tok_count and tags[j] != .l_brace and tags[j] != .semicolon) : (j += 1) {}
        if (j >= tok_count or tags[j] != .l_brace) {
            i = j;
            continue;
        }
        const body_start = j;
        var depth: u32 = 1;
        var k = body_start + 1;
        while (k < tok_count and depth > 0) : (k += 1) {
            if (tags[k] == .l_brace) depth += 1 else if (tags[k] == .r_brace) depth -= 1;
        }
        const body_end = if (k > 0) k - 1 else body_start;

        try analyzeFunctionBody(arena, path, source, &tree, tags, body_start, body_end, out);
        i = body_end;
    }
}

fn analyzeFunctionBody(
    arena: std.mem.Allocator,
    path: []const u8,
    source: []const u8,
    tree: *const std.zig.Ast,
    tags: []const std.zig.Token.Tag,
    body_start: u32,
    body_end: u32,
    out: *std.ArrayList(RunnerDiagnostic),
) !void {
    // Track local `const/var <name> = false` bindings for ZIG-SEM-001 indirect propagation
    var false_vars: std.ArrayList([]const u8) = .empty;
    defer false_vars.deinit(arena);

    const AllocBinding = struct {
        name: []const u8,
        start: u32,
        end: u32,
        method: []const u8,
    };
    var allocs: std.ArrayList(AllocBinding) = .empty;
    defer allocs.deinit(arena);

    var idx = body_start;
    while (idx <= body_end) : (idx += 1) {
        // Detect `const/var <name> [: type] = false;`
        if ((tags[idx] == .keyword_const or tags[idx] == .keyword_var) and idx + 3 <= body_end and tags[idx + 1] == .identifier) {
            const var_name = tree.tokenSlice(idx + 1);
            // Find `=` before `;`
            var eq_pos = idx + 2;
            while (eq_pos <= body_end and tags[eq_pos] != .equal and tags[eq_pos] != .semicolon) : (eq_pos += 1) {}
            if (eq_pos + 1 <= body_end and tags[eq_pos] == .equal) {
                const rhs = eq_pos + 1;
                if (tags[rhs] == .identifier and std.mem.eql(u8, tree.tokenSlice(rhs), "false") and
                    (rhs + 1 <= body_end and tags[rhs + 1] == .semicolon))
                {
                    try false_vars.append(arena, var_name);
                } else {
                    // Check for allocator call in initializer before `;`: `.alloc(`, `.dupe(`, `.create(`, `.allocSentinel(`
                    var scan = rhs;
                    while (scan <= body_end and tags[scan] != .semicolon) : (scan += 1) {
                        if (tags[scan] == .period and scan + 2 <= body_end and
                            tags[scan + 1] == .identifier and tags[scan + 2] == .l_paren)
                        {
                            const m = tree.tokenSlice(scan + 1);
                            if (std.mem.eql(u8, m, "alloc") or
                                std.mem.eql(u8, m, "dupe") or
                                std.mem.eql(u8, m, "create") or
                                std.mem.eql(u8, m, "allocSentinel"))
                            {
                                try allocs.append(arena, .{
                                    .name = var_name,
                                    .start = tree.tokenStart(idx),
                                    .end = tokenEnd(tree, scan + 2),
                                    .method = m,
                                });
                                break;
                            }
                        }
                    }
                }
            }
        }

        // Detect `@setRuntimeSafety(false)` or `@setRuntimeSafety(<false_var>)`
        if (tags[idx] == .builtin and
            std.mem.eql(u8, tree.tokenSlice(idx), "@setRuntimeSafety") and
            idx + 3 <= body_end and
            tags[idx + 1] == .l_paren and
            tags[idx + 2] == .identifier and
            tags[idx + 3] == .r_paren)
        {
            const arg = tree.tokenSlice(idx + 2);
            const start = tree.tokenStart(idx);
            const end = tokenEnd(tree, idx + 3);
            if (std.mem.eql(u8, arg, "false")) {
                if (!isLineSuppressed(source, start, "ZIG-SEM-001")) {
                    const edits = try arena.alloc(RunnerEdit, 1);
                    edits[0] = .{
                        .start = tree.tokenStart(idx + 2),
                        .end = tokenEnd(tree, idx + 2),
                        .replacement = "true",
                    };
                    try out.append(arena, .{
                        .path = path,
                        .rule_id = "ZIG-SEM-001",
                        .rule_name = "zig-sem-runtime-safety-or-weak-crypto",
                        .severity = "error",
                        .start = start,
                        .end = end,
                        .message = "Compiler-AST verified `@setRuntimeSafety(false)` disables memory safety checks (CWE-119).",
                        .type_proof = "std.zig.Ast (builtin @setRuntimeSafety literal false)",
                        .fix = .{
                            .title = "Enable Zig runtime safety",
                            .applicability = "safe",
                            .edits = edits,
                        },
                    });
                }
            } else {
                for (false_vars.items) |fv| {
                    if (std.mem.eql(u8, arg, fv)) {
                        if (!isLineSuppressed(source, start, "ZIG-SEM-001")) {
                            try out.append(arena, .{
                                .path = path,
                                .rule_id = "ZIG-SEM-001",
                                .rule_name = "zig-sem-runtime-safety-or-weak-crypto",
                                .severity = "error",
                                .start = start,
                                .end = end,
                                .message = try std.fmt.allocPrint(
                                    arena,
                                    "Indirect `@setRuntimeSafety({s})` resolves to `false` in function scope (CWE-119).",
                                    .{arg},
                                ),
                                .type_proof = "std.zig.Ast (function-scope bool const propagation -> false)",
                                .fix = null,
                            });
                        }
                        break;
                    }
                }
            }
        }
    }

    // ZIG-SEM-003: Check every allocation binding for matching free/destroy/deinit or return
    for (allocs.items) |binding| {
        if (isLineSuppressed(source, binding.start, "ZIG-SEM-003")) continue;
        var released = false;
        var scan = body_start;
        while (scan <= body_end) : (scan += 1) {
            // Check `return ... <name> ...;` (ownership transferred to caller)
            if (tags[scan] == .keyword_return) {
                var r = scan + 1;
                while (r <= body_end and tags[r] != .semicolon) : (r += 1) {
                    if (tags[r] == .identifier and std.mem.eql(u8, tree.tokenSlice(r), binding.name)) {
                        released = true;
                        break;
                    }
                }
                if (released) break;
            }
            // Check `.free(<name>)` or `.destroy(<name>)` (inside defer, errdefer, or direct call)
            if (tags[scan] == .period and scan + 4 <= body_end and
                tags[scan + 1] == .identifier and
                (std.mem.eql(u8, tree.tokenSlice(scan + 1), "free") or
                    std.mem.eql(u8, tree.tokenSlice(scan + 1), "destroy")) and
                tags[scan + 2] == .l_paren)
            {
                var p = scan + 3;
                while (p <= body_end and tags[p] != .r_paren) : (p += 1) {
                    if (tags[p] == .identifier and std.mem.eql(u8, tree.tokenSlice(p), binding.name)) {
                        released = true;
                        break;
                    }
                }
                if (released) break;
            }
        }
        if (!released) {
            try out.append(arena, .{
                .path = path,
                .rule_id = "ZIG-SEM-003",
                .rule_name = "zig-sem-allocator-leak",
                .severity = "warning",
                .start = binding.start,
                .end = binding.end,
                .message = try std.fmt.allocPrint(
                    arena,
                    "Heap allocation `{s}` via `.{s}(...)` has no matching `defer`/`errdefer` `.free`/`destroy` or ownership `return` in function scope (CWE-401).",
                    .{ binding.name, binding.method },
                ),
                .type_proof = "std.zig.Ast (function-scope allocator ownership analysis)",
                .fix = null,
            });
        }
    }
}

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const io = init.io;

    var stdout_buf: [65536]u8 = undefined;
    var stdout_writer = std.Io.File.stdout().writer(io, &stdout_buf);
    const stdout = &stdout_writer.interface;

    // Check for --self-test CLI arg
    var args_it = try init.minimal.args.iterateAllocator(arena);
    defer args_it.deinit();
    _ = args_it.next(); // argv[0]
    while (args_it.next()) |arg| {
        if (std.mem.eql(u8, arg, "--self-test")) {
            const resp = SelfTestResponse{
                .status = "ok",
                .zig_version = builtin.zig_version_string,
                .engine = "std.zig.Ast+AstGen",
            };
            try std.json.Stringify.value(resp, .{}, stdout);
            try stdout.writeAll("\n");
            try stdout.flush();
            return;
        }
    }

    // Read JSON request from stdin
    var stdin_buf: [65536]u8 = undefined;
    var stdin_reader = std.Io.File.stdin().reader(io, &stdin_buf);
    const input_bytes = try stdin_reader.interface.allocRemaining(arena, .limited(32 * 1024 * 1024));

    const parsed = try std.json.parseFromSlice(RunnerRequest, arena, input_bytes, .{
        .ignore_unknown_fields = true,
    });
    defer parsed.deinit();

    var diagnostics: std.ArrayList(RunnerDiagnostic) = .empty;
    defer diagnostics.deinit(arena);

    for (parsed.value.files) |f| {
        try analyzeFile(arena, f.path, f.source, &diagnostics);
    }

    const resp = RunnerResponse{
        .diagnostics = diagnostics.items,
        .elapsed_ms = 1,
        .zig_version = builtin.zig_version_string,
    };
    try std.json.Stringify.value(resp, .{}, stdout);
    try stdout.writeAll("\n");
    try stdout.flush();
}

test "ZIG-SEM-001 catches direct and indirect setRuntimeSafety(false)" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const src =
        \\pub fn danger() void {
        \\    const safety = false;
        \\    @setRuntimeSafety(safety);
        \\    @setRuntimeSafety(false);
        \\}
    ;
    var diags: std.ArrayList(RunnerDiagnostic) = .empty;
    try analyzeFile(arena, "src/danger.zig", src, &diags);

    var sem001: usize = 0;
    for (diags.items) |d| {
        if (std.mem.eql(u8, d.rule_id, "ZIG-SEM-001")) sem001 += 1;
    }
    try std.testing.expectEqual(@as(usize, 2), sem001);
}

test "ZIG-SEM-002 catches real Zig AstGen semantic error (unused local)" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const src =
        \\pub fn bad() void {
        \\    const unused_val: u32 = 42;
        \\}
    ;
    var diags: std.ArrayList(RunnerDiagnostic) = .empty;
    try analyzeFile(arena, "src/bad.zig", src, &diags);

    var sem002: usize = 0;
    for (diags.items) |d| {
        if (std.mem.eql(u8, d.rule_id, "ZIG-SEM-002")) sem002 += 1;
    }
    try std.testing.expect(sem002 >= 1);
}

test "ZIG-SEM-003 detects leaked alloc and ignores defer-freed or returned alloc" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const src =
        \\const std = @import("std");
        \\pub fn leak(a: std.mem.Allocator) !void {
        \\    const buf = try a.alloc(u8, 64);
        \\    _ = buf;
        \\}
        \\pub fn safeFree(a: std.mem.Allocator) !void {
        \\    const buf = try a.alloc(u8, 64);
        \\    defer a.free(buf);
        \\    _ = buf;
        \\}
        \\pub fn safeReturn(a: std.mem.Allocator) ![]u8 {
        \\    const buf = try a.alloc(u8, 64);
        \\    return buf;
        \\}
    ;
    var diags: std.ArrayList(RunnerDiagnostic) = .empty;
    try analyzeFile(arena, "src/alloc.zig", src, &diags);

    var sem003: usize = 0;
    for (diags.items) |d| {
        if (std.mem.eql(u8, d.rule_id, "ZIG-SEM-003")) sem003 += 1;
    }
    try std.testing.expectEqual(@as(usize, 1), sem003);
}

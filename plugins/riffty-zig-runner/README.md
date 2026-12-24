# `riffty-zig-runner` — Tier 2 Zig Semantic Sidecar

100% Zig stdlib (MIT license, zero third-party dependencies) semantic analyzer sidecar powered by the real Zig compiler frontend (`std.zig.Ast` + `std.zig.AstGen`).

## Rules
- `ZIG-SEM-001`: Direct & indirect (`const safety = false; @setRuntimeSafety(safety)`) runtime safety disabling + import-resolved weak crypto (`std.crypto.hash.Md5`/`Sha1`).
- `ZIG-SEM-002`: Real Zig compiler parse (`std.zig.Ast.parse`) and ZIR semantic (`std.zig.AstGen.generate`) errors.
- `ZIG-SEM-003`: Heap allocation (`alloc`/`dupe`/`create`/`allocSentinel`) without matching `defer`/`errdefer` `free`/`destroy` or ownership `return`.

## Build & Test
```bash
zig test plugins/riffty-zig-runner/main.zig
zig build-exe -O ReleaseSafe plugins/riffty-zig-runner/main.zig -femit-bin=target/riffty-zig-runner
./target/riffty-zig-runner --self-test
```

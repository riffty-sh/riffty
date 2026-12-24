# `riffty-cpp-runner` (Tier 2 C++ Semantic Sidecar)

Standalone C++20 sidecar with **zero third-party dependencies** and **zero GPL**, backed by LLVM/Clang (`Apache-2.0 WITH LLVM-exception`).

## Build & Self-Test

```bash
/opt/homebrew/opt/llvm/bin/clang++ -std=c++20 -O2 -Wall -Wextra \
  plugins/riffty-cpp-runner/main.cpp -o target/riffty-cpp-runner
./target/riffty-cpp-runner --self-test
```

## Rules Emitted
- `CPP-SEM-001`: Clang semantic AST (`CallExpr` -> `DeclRefExpr`) resolved weak digest (`EVP_md5`/`EVP_sha1`, with Safe autofix when direct call) or unsafe C API (`gets`/`strcpy`/`strcat`/`sprintf`/`vsprintf`), including through macros/aliases.
- `CPP-SEM-002`: Clang semantic compiler diagnostics (`-Wformat-security`, `-Wuninitialized`, `-Wreturn-stack-address`, `-Wsizeof-pointer-memaccess`, `-Wdangling`, `-Wuse-after-free`, `-Warray-bounds`).
- `CPP-SEM-003`: Clang AST-verified raw `CXXNewExpr` allocation without a smart pointer wrapper (`unique_ptr`/`shared_ptr`) or `CXXDeleteExpr` in enclosing function scope.

// riffty-cpp-runner: Tier 2 C++ semantic sidecar backed by LLVM/Clang (Apache-2.0 WITH LLVM-exception).
// Zero third-party dependencies. Zero GPL. Pure C++20 stdlib + POSIX.

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <sys/wait.h>
#include <unistd.h>
#include <variant>
#include <vector>

namespace fs = std::filesystem;

// ---------------------------------------------------------------------------
// Minimal zero-dependency JSON AST & parser/serializer
// ---------------------------------------------------------------------------

struct JsonValue;
using JsonObject = std::map<std::string, JsonValue>;
using JsonArray = std::vector<JsonValue>;

struct JsonValue {
    std::variant<std::nullptr_t, bool, int64_t, double, std::string, JsonArray, JsonObject> data;

    JsonValue() : data(nullptr) {}
    JsonValue(std::nullptr_t) : data(nullptr) {}
    JsonValue(bool b) : data(b) {}
    JsonValue(int64_t n) : data(n) {}
    JsonValue(double d) : data(d) {}
    JsonValue(std::string s) : data(std::move(s)) {}
    JsonValue(JsonArray a) : data(std::move(a)) {}
    JsonValue(JsonObject o) : data(std::move(o)) {}

    bool is_object() const { return std::holds_alternative<JsonObject>(data); }
    bool is_array() const { return std::holds_alternative<JsonArray>(data); }
    bool is_string() const { return std::holds_alternative<std::string>(data); }
    bool is_int() const { return std::holds_alternative<int64_t>(data); }

    const JsonObject& as_object() const { return std::get<JsonObject>(data); }
    const JsonArray& as_array() const { return std::get<JsonArray>(data); }
    const std::string& as_string() const { return std::get<std::string>(data); }
    int64_t as_int() const { return std::get<int64_t>(data); }

    const JsonValue* get(const std::string& key) const {
        if (!is_object()) return nullptr;
        const auto& obj = as_object();
        auto it = obj.find(key);
        return it == obj.end() ? nullptr : &it->second;
    }

    std::string get_str(const std::string& key, const std::string& def = "") const {
        const auto* v = get(key);
        return (v && v->is_string()) ? v->as_string() : def;
    }

    std::optional<int64_t> get_int(const std::string& key) const {
        const auto* v = get(key);
        if (v && v->is_int()) return v->as_int();
        return std::nullopt;
    }
};

class JsonParser {
    const std::string& src_;
    size_t pos_ = 0;

    void skip_ws() {
        while (pos_ < src_.size() &&
               (src_[pos_] == ' ' || src_[pos_] == '\t' || src_[pos_] == '\n' || src_[pos_] == '\r')) {
            ++pos_;
        }
    }

    bool parse_string(std::string& out) {
        if (pos_ >= src_.size() || src_[pos_] != '"') return false;
        ++pos_;
        out.clear();
        while (pos_ < src_.size()) {
            char c = src_[pos_++];
            if (c == '"') return true;
            if (c == '\\') {
                if (pos_ >= src_.size()) return false;
                char esc = src_[pos_++];
                switch (esc) {
                    case '"': out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/': out.push_back('/'); break;
                    case 'b': out.push_back('\b'); break;
                    case 'f': out.push_back('\f'); break;
                    case 'n': out.push_back('\n'); break;
                    case 'r': out.push_back('\r'); break;
                    case 't': out.push_back('\t'); break;
                    case 'u': {
                        if (pos_ + 4 > src_.size()) return false;
                        unsigned int code = 0;
                        for (int k = 0; k < 4; ++k) {
                            char h = src_[pos_++];
                            code <<= 4;
                            if (h >= '0' && h <= '9') code |= (h - '0');
                            else if (h >= 'a' && h <= 'f') code |= (h - 'a' + 10);
                            else if (h >= 'A' && h <= 'F') code |= (h - 'A' + 10);
                            else return false;
                        }
                        if (code < 0x80) {
                            out.push_back(static_cast<char>(code));
                        } else if (code < 0x800) {
                            out.push_back(static_cast<char>(0xC0 | (code >> 6)));
                            out.push_back(static_cast<char>(0x80 | (code & 0x3F)));
                        } else {
                            out.push_back(static_cast<char>(0xE0 | (code >> 12)));
                            out.push_back(static_cast<char>(0x80 | ((code >> 6) & 0x3F)));
                            out.push_back(static_cast<char>(0x80 | (code & 0x3F)));
                        }
                        break;
                    }
                    default: out.push_back(esc); break;
                }
            } else {
                out.push_back(c);
            }
        }
        return false;
    }

    bool parse_number(JsonValue& out) {
        size_t start = pos_;
        if (pos_ < src_.size() && src_[pos_] == '-') ++pos_;
        bool is_float = false;
        while (pos_ < src_.size() && std::isdigit(static_cast<unsigned char>(src_[pos_]))) ++pos_;
        if (pos_ < src_.size() && src_[pos_] == '.') {
            is_float = true;
            ++pos_;
            while (pos_ < src_.size() && std::isdigit(static_cast<unsigned char>(src_[pos_]))) ++pos_;
        }
        if (pos_ < src_.size() && (src_[pos_] == 'e' || src_[pos_] == 'E')) {
            is_float = true;
            ++pos_;
            if (pos_ < src_.size() && (src_[pos_] == '+' || src_[pos_] == '-')) ++pos_;
            while (pos_ < src_.size() && std::isdigit(static_cast<unsigned char>(src_[pos_]))) ++pos_;
        }
        if (pos_ == start) return false;
        std::string token = src_.substr(start, pos_ - start);
        try {
            if (is_float) {
                out = JsonValue(std::stod(token));
            } else {
                out = JsonValue(static_cast<int64_t>(std::stoll(token)));
            }
        } catch (...) {
            return false;
        }
        return true;
    }

public:
    explicit JsonParser(const std::string& src) : src_(src) {}

    bool parse_value(JsonValue& out) {
        skip_ws();
        if (pos_ >= src_.size()) return false;
        char c = src_[pos_];
        if (c == '"') {
            std::string s;
            if (!parse_string(s)) return false;
            out = JsonValue(std::move(s));
            return true;
        }
        if (c == '{') {
            ++pos_;
            JsonObject obj;
            skip_ws();
            if (pos_ < src_.size() && src_[pos_] == '}') {
                ++pos_;
                out = JsonValue(std::move(obj));
                return true;
            }
            while (pos_ < src_.size()) {
                skip_ws();
                std::string key;
                if (!parse_string(key)) return false;
                skip_ws();
                if (pos_ >= src_.size() || src_[pos_] != ':') return false;
                ++pos_;
                JsonValue val;
                if (!parse_value(val)) return false;
                obj[std::move(key)] = std::move(val);
                skip_ws();
                if (pos_ < src_.size() && src_[pos_] == ',') {
                    ++pos_;
                    continue;
                }
                if (pos_ < src_.size() && src_[pos_] == '}') {
                    ++pos_;
                    out = JsonValue(std::move(obj));
                    return true;
                }
                return false;
            }
            return false;
        }
        if (c == '[') {
            ++pos_;
            JsonArray arr;
            skip_ws();
            if (pos_ < src_.size() && src_[pos_] == ']') {
                ++pos_;
                out = JsonValue(std::move(arr));
                return true;
            }
            while (pos_ < src_.size()) {
                JsonValue elem;
                if (!parse_value(elem)) return false;
                arr.push_back(std::move(elem));
                skip_ws();
                if (pos_ < src_.size() && src_[pos_] == ',') {
                    ++pos_;
                    continue;
                }
                if (pos_ < src_.size() && src_[pos_] == ']') {
                    ++pos_;
                    out = JsonValue(std::move(arr));
                    return true;
                }
                return false;
            }
            return false;
        }
        if (c == 't' && src_.compare(pos_, 4, "true") == 0) {
            pos_ += 4;
            out = JsonValue(true);
            return true;
        }
        if (c == 'f' && src_.compare(pos_, 5, "false") == 0) {
            pos_ += 5;
            out = JsonValue(false);
            return true;
        }
        if (c == 'n' && src_.compare(pos_, 4, "null") == 0) {
            pos_ += 4;
            out = JsonValue(nullptr);
            return true;
        }
        return parse_number(out);
    }
};

static std::string json_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    out.push_back('"');
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    out.push_back('"');
    return out;
}

// ---------------------------------------------------------------------------
// Subprocess helper (POSIX fork/exec, zero shell injection)
// ---------------------------------------------------------------------------

struct ProcessResult {
    int exit_code = -1;
    std::string stdout_data;
    std::string stderr_data;
};

static ProcessResult run_process(const std::vector<std::string>& args) {
    ProcessResult res;
    int out_pipe[2];
    int err_pipe[2];
    if (pipe(out_pipe) != 0) return res;
    if (pipe(err_pipe) != 0) {
        close(out_pipe[0]);
        close(out_pipe[1]);
        return res;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(out_pipe[0]);
        close(out_pipe[1]);
        close(err_pipe[0]);
        close(err_pipe[1]);
        return res;
    }
    if (pid == 0) {
        dup2(out_pipe[1], STDOUT_FILENO);
        dup2(err_pipe[1], STDERR_FILENO);
        close(out_pipe[0]);
        close(out_pipe[1]);
        close(err_pipe[0]);
        close(err_pipe[1]);

        int devnull = open("/dev/null", O_RDONLY);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            close(devnull);
        }

        std::vector<char*> argv;
        argv.reserve(args.size() + 1);
        for (const auto& a : args) {
            argv.push_back(const_cast<char*>(a.c_str()));
        }
        argv.push_back(nullptr);
        execvp(argv[0], argv.data());
        _exit(127);
    }

    close(out_pipe[1]);
    close(err_pipe[1]);

    // Read both pipes without deadlocking using non-blocking polling via fd_set
    int out_fd = out_pipe[0];
    int err_fd = err_pipe[0];
    bool out_open = true;
    bool err_open = true;
    char buf[8192];

    while (out_open || err_open) {
        fd_set rfds;
        FD_ZERO(&rfds);
        int max_fd = -1;
        if (out_open) {
            FD_SET(out_fd, &rfds);
            max_fd = std::max(max_fd, out_fd);
        }
        if (err_open) {
            FD_SET(err_fd, &rfds);
            max_fd = std::max(max_fd, err_fd);
        }
        if (select(max_fd + 1, &rfds, nullptr, nullptr, nullptr) <= 0) break;
        if (out_open && FD_ISSET(out_fd, &rfds)) {
            ssize_t n = read(out_fd, buf, sizeof(buf));
            if (n > 0) res.stdout_data.append(buf, static_cast<size_t>(n));
            else {
                close(out_fd);
                out_open = false;
            }
        }
        if (err_open && FD_ISSET(err_fd, &rfds)) {
            ssize_t n = read(err_fd, buf, sizeof(buf));
            if (n > 0) res.stderr_data.append(buf, static_cast<size_t>(n));
            else {
                close(err_fd);
                err_open = false;
            }
        }
    }
    if (out_open) close(out_fd);
    if (err_open) close(err_fd);

    int status = 0;
    waitpid(pid, &status, 0);
    if (WIFEXITED(status)) res.exit_code = WEXITSTATUS(status);
    return res;
}

static std::string find_clang_binary() {
    if (const char* env = std::getenv("RIFFTY_CLANG_BIN")) {
        if (*env != '\0' && fs::exists(env)) return env;
    }
    const char* candidates[] = {
        "/opt/homebrew/opt/llvm/bin/clang++",
        "/opt/homebrew/opt/llvm@16/bin/clang++",
        "/usr/local/opt/llvm/bin/clang++",
        "/usr/bin/clang++",
    };
    for (const char* c : candidates) {
        if (fs::exists(c)) return c;
    }
    return "clang++";
}

static std::string detect_clang_version(const std::string& clang_bin) {
    auto r = run_process({clang_bin, "--version"});
    if (r.exit_code != 0) return "";
    auto nl = r.stdout_data.find('\n');
    return nl == std::string::npos ? r.stdout_data : r.stdout_data.substr(0, nl);
}

// ---------------------------------------------------------------------------
// Diagnostic model & line-offset helpers
// ---------------------------------------------------------------------------

struct RunnerEdit {
    uint32_t start = 0;
    uint32_t end = 0;
    std::string replacement;
};

struct RunnerFix {
    std::string title;
    std::string applicability;
    std::vector<RunnerEdit> edits;
};

struct RunnerDiag {
    std::string path;
    std::string rule_id;
    std::string rule_name;
    std::string severity;
    uint32_t start = 0;
    uint32_t end = 0;
    std::string message;
    std::string type_proof;
    std::optional<RunnerFix> fix;
};

static std::vector<size_t> compute_line_starts(const std::string& src) {
    std::vector<size_t> starts{0};
    for (size_t i = 0; i < src.size(); ++i) {
        if (src[i] == '\n' && i + 1 <= src.size()) {
            starts.push_back(i + 1);
        }
    }
    return starts;
}

static std::pair<uint32_t, uint32_t> line_col_to_range(
    const std::string& src,
    const std::vector<size_t>& line_starts,
    size_t line_1based,
    size_t col_1based) {
    if (line_1based == 0 || line_1based > line_starts.size()) {
        return {0, 0};
    }
    size_t ls = line_starts[line_1based - 1];
    size_t le = (line_1based < line_starts.size()) ? line_starts[line_1based] : src.size();
    while (le > ls && (src[le - 1] == '\n' || src[le - 1] == '\r')) --le;
    size_t start = std::min(ls + (col_1based > 0 ? col_1based - 1 : 0), le);
    size_t end = start;
    while (end < le && (std::isalnum(static_cast<unsigned char>(src[end])) || src[end] == '_')) {
        ++end;
    }
    if (end == start && start < le) end = std::min(le, start + 1);
    return {static_cast<uint32_t>(start), static_cast<uint32_t>(end)};
}

static bool is_suppressed_at(const std::string& src, const std::vector<size_t>& line_starts, uint32_t offset, const std::string& rule_id) {
    auto it = std::upper_bound(line_starts.begin(), line_starts.end(), static_cast<size_t>(offset));
    size_t line_idx = (it == line_starts.begin()) ? 0 : static_cast<size_t>(std::distance(line_starts.begin(), it) - 1);
    auto check_line = [&](size_t idx) -> bool {
        if (idx >= line_starts.size()) return false;
        size_t s = line_starts[idx];
        size_t e = (idx + 1 < line_starts.size()) ? line_starts[idx + 1] : src.size();
        std::string line = src.substr(s, e - s);
        size_t pos = line.find("riffty:");
        if (pos == std::string::npos) pos = line.find("sealdag:");
        if (pos == std::string::npos) return false;
        size_t ig = line.find("ignore", pos);
        if (ig == std::string::npos) return false;
        size_t br = line.find('[', ig);
        if (br != std::string::npos) {
            size_t end_br = line.find(']', br);
            if (end_br != std::string::npos) {
                std::string ids = line.substr(br + 1, end_br - br - 1);
                return ids.find('*') != std::string::npos || ids.find(rule_id) != std::string::npos;
            }
        }
        return true;
    };
    return check_line(line_idx) || (line_idx > 0 && check_line(line_idx - 1));
}

// ---------------------------------------------------------------------------
// Clang AST JSON analysis (CPP-SEM-001 & CPP-SEM-003)
// ---------------------------------------------------------------------------

static std::optional<std::pair<uint32_t, uint32_t>> extract_loc_offset_len(const JsonValue* loc) {
    if (!loc || !loc->is_object()) return std::nullopt;
    if (auto off = loc->get_int("offset")) {
        int64_t len = loc->get_int("tokLen").value_or(1);
        return std::make_pair(static_cast<uint32_t>(*off), static_cast<uint32_t>(std::max<int64_t>(len, 0)));
    }
    if (const auto* exp = loc->get("expansionLoc")) {
        return extract_loc_offset_len(exp);
    }
    return std::nullopt;
}

static std::optional<std::pair<uint32_t, uint32_t>> extract_node_range(const JsonValue& node, size_t src_len) {
    const auto* range = node.get("range");
    if (!range || !range->is_object()) return std::nullopt;
    auto b = extract_loc_offset_len(range->get("begin"));
    auto e = extract_loc_offset_len(range->get("end"));
    if (!b || !e) return std::nullopt;
    uint32_t start = b->first;
    uint32_t end = e->first + e->second;
    if (start > src_len || end > src_len || start > end) return std::nullopt;
    return std::make_pair(start, end);
}

static bool subtree_contains_kind(const JsonValue& node, const std::string& target_kind) {
    if (!node.is_object()) return false;
    if (node.get_str("kind") == target_kind) return true;
    if (const auto* inner = node.get("inner"); inner && inner->is_array()) {
        for (const auto& child : inner->as_array()) {
            if (subtree_contains_kind(child, target_kind)) return true;
        }
    }
    return false;
}

static const JsonValue* find_first_kind(const JsonValue& node, const std::string& target_kind) {
    if (!node.is_object()) return nullptr;
    if (node.get_str("kind") == target_kind) return &node;
    if (const auto* inner = node.get("inner"); inner && inner->is_array()) {
        for (const auto& child : inner->as_array()) {
            if (const auto* found = find_first_kind(child, target_kind)) return found;
        }
    }
    return nullptr;
}

static bool is_smart_ptr_type(const std::string& qual_type) {
    return qual_type.find("unique_ptr") != std::string::npos ||
           qual_type.find("shared_ptr") != std::string::npos ||
           qual_type.find("intrusive_ptr") != std::string::npos;
}

static void walk_function_body(
    const JsonValue& node,
    bool parent_is_smart_ptr_ctor,
    bool func_has_delete,
    const std::string& rel_path,
    const std::string& src,
    const std::vector<size_t>& line_starts,
    std::vector<RunnerDiag>& out) {
    if (!node.is_object()) return;
    const std::string kind = node.get_str("kind");

    // CPP-SEM-001: Clang-resolved CallExpr to weak digest or unsafe C API (including via macros/aliases)
    if (kind == "CallExpr") {
        if (const auto* inner = node.get("inner"); inner && inner->is_array() && !inner->as_array().empty()) {
            const auto* callee_ref = find_first_kind(inner->as_array()[0], "DeclRefExpr");
            if (callee_ref) {
                const auto* ref_decl = callee_ref->get("referencedDecl");
                if (ref_decl && ref_decl->is_object()) {
                    std::string fn_name = ref_decl->get_str("name");
                    std::string fn_type;
                    if (const auto* t = ref_decl->get("type")) {
                        fn_type = t->get_str("qualType");
                    }
                    bool is_weak_hash = (fn_name == "EVP_md5" || fn_name == "EVP_sha1");
                    bool is_unsafe_c = (fn_name == "gets" || fn_name == "strcpy" || fn_name == "strcat" ||
                                        fn_name == "sprintf" || fn_name == "vsprintf");
                    if (is_weak_hash || is_unsafe_c) {
                        if (auto span = extract_node_range(node, src.size())) {
                            if (!is_suppressed_at(src, line_starts, span->first, "CPP-SEM-001")) {
                                RunnerDiag d;
                                d.path = rel_path;
                                d.rule_id = "CPP-SEM-001";
                                d.rule_name = "cpp-sem-weak-or-unsafe-api";
                                d.severity = "error";
                                d.start = span->first;
                                d.end = span->second;
                                d.type_proof = "clang_ast:CallExpr->DeclRefExpr(" + fn_name + " : " + fn_type + ")";
                                if (is_weak_hash) {
                                    d.message = "Clang semantic AST resolved weak cryptographic digest `" + fn_name +
                                                "()` (CWE-327); migrate to `EVP_sha256()`.";
                                    std::string slice = src.substr(span->first, span->second - span->first);
                                    if (slice == "EVP_md5()" || slice == "EVP_sha1()") {
                                        RunnerFix fx;
                                        fx.title = "Replace weak `" + fn_name + "()` with `EVP_sha256()`";
                                        fx.applicability = "safe";
                                        fx.edits.push_back(RunnerEdit{span->first, span->second, "EVP_sha256()"});
                                        d.fix = std::move(fx);
                                    }
                                } else {
                                    d.message = "Clang semantic AST resolved unsafe unbounded C API `" + fn_name +
                                                "()` (CWE-120); migrate to bounded C++ standard alternatives.";
                                }
                                out.push_back(std::move(d));
                            }
                        }
                    }
                }
            }
        }
    }

    // CPP-SEM-003: Unmanaged raw CXXNewExpr without smart pointer wrapper or CXXDeleteExpr in function scope
    if (kind == "CXXNewExpr" && !parent_is_smart_ptr_ctor && !func_has_delete) {
        std::string alloc_type;
        if (const auto* t = node.get("type")) {
            alloc_type = t->get_str("qualType");
        }
        if (auto span = extract_node_range(node, src.size())) {
            if (!is_suppressed_at(src, line_starts, span->first, "CPP-SEM-003")) {
                RunnerDiag d;
                d.path = rel_path;
                d.rule_id = "CPP-SEM-003";
                d.rule_name = "cpp-sem-unmanaged-raw-new";
                d.severity = "warning";
                d.start = span->first;
                d.end = span->second;
                d.message = "Clang AST verified raw `new` allocation (`" + alloc_type +
                            "`) with no smart pointer wrapper or `delete` in function scope (CWE-401); prefer `std::make_unique`.";
                d.type_proof = "clang_ast:CXXNewExpr(" + alloc_type + ", has_delete=false, smart_ptr=false)";
                out.push_back(std::move(d));
            }
        }
    }

    bool next_smart_ptr = false;
    if (kind == "CXXConstructExpr") {
        if (const auto* t = node.get("type")) {
            next_smart_ptr = is_smart_ptr_type(t->get_str("qualType"));
        }
    }

    if (const auto* inner = node.get("inner"); inner && inner->is_array()) {
        for (const auto& child : inner->as_array()) {
            walk_function_body(child, next_smart_ptr, func_has_delete, rel_path, src, line_starts, out);
        }
    }
}

static void walk_tu_decls(
    const JsonValue& node,
    std::string& current_file,
    const std::string& target_file,
    const std::string& rel_path,
    const std::string& src,
    const std::vector<size_t>& line_starts,
    std::vector<RunnerDiag>& out) {
    if (!node.is_object()) return;
    if (const auto* loc = node.get("loc"); loc && loc->is_object()) {
        std::string f = loc->get_str("file");
        if (!f.empty()) current_file = f;
    }

    const std::string kind = node.get_str("kind");
    bool in_target = (current_file == target_file);

    if (in_target && (kind == "FunctionDecl" || kind == "CXXMethodDecl" || kind == "CXXConstructorDecl")) {
        bool has_delete = subtree_contains_kind(node, "CXXDeleteExpr");
        if (const auto* inner = node.get("inner"); inner && inner->is_array()) {
            for (const auto& child : inner->as_array()) {
                if (child.get_str("kind") == "CompoundStmt") {
                    walk_function_body(child, false, has_delete, rel_path, src, line_starts, out);
                }
            }
        }
        return;
    }

    if (const auto* inner = node.get("inner"); inner && inner->is_array()) {
        for (const auto& child : inner->as_array()) {
            walk_tu_decls(child, current_file, target_file, rel_path, src, line_starts, out);
        }
    }
}

// ---------------------------------------------------------------------------
// Clang stderr semantic diagnostics parser (CPP-SEM-002)
// ---------------------------------------------------------------------------

static bool is_tracked_clang_warning(const std::string& flag) {
    static const std::set<std::string> tracked = {
        "-Wformat-security",
        "-Wformat",
        "-Wuninitialized",
        "-Wsometimes-uninitialized",
        "-Wreturn-stack-address",
        "-Wdangling",
        "-Wdangling-gsl",
        "-Wuse-after-free",
        "-Warray-bounds",
        "-Wsizeof-pointer-memaccess",
        "-Wstring-plus-int",
    };
    return tracked.count(flag) > 0;
}

static void parse_clang_stderr_diagnostics(
    const std::string& stderr_text,
    const std::string& temp_file_path,
    const std::string& rel_path,
    const std::string& src,
    const std::vector<size_t>& line_starts,
    std::vector<RunnerDiag>& out) {
    std::istringstream iss(stderr_text);
    std::string line;
    std::string prefix = temp_file_path + ":";

    while (std::getline(iss, line)) {
        if (line.rfind(prefix, 0) != 0) continue;
        size_t p1 = prefix.size();
        size_t c1 = line.find(':', p1);
        if (c1 == std::string::npos) continue;
        size_t c2 = line.find(':', c1 + 1);
        if (c2 == std::string::npos) continue;

        size_t line_no = 0;
        size_t col_no = 0;
        try {
            line_no = std::stoull(line.substr(p1, c1 - p1));
            col_no = std::stoull(line.substr(c1 + 1, c2 - c1 - 1));
        } catch (...) {
            continue;
        }

        std::string rest = line.substr(c2 + 1);
        while (!rest.empty() && rest[0] == ' ') rest.erase(rest.begin());
        bool is_warn = rest.rfind("warning:", 0) == 0;
        bool is_err = rest.rfind("error:", 0) == 0;
        if (!is_warn && !is_err) continue;

        std::string msg = rest.substr(is_warn ? 8 : 6);
        while (!msg.empty() && msg[0] == ' ') msg.erase(msg.begin());

        std::string flag;
        auto lbr = msg.rfind("[-W");
        auto rbr = msg.rfind(']');
        if (lbr != std::string::npos && rbr != std::string::npos && rbr > lbr) {
            flag = msg.substr(lbr + 1, rbr - lbr - 1);
        }
        if (flag.empty() || !is_tracked_clang_warning(flag)) continue;

        auto [start, end] = line_col_to_range(src, line_starts, line_no, col_no);
        if (is_suppressed_at(src, line_starts, start, "CPP-SEM-002")) continue;

        RunnerDiag d;
        d.path = rel_path;
        d.rule_id = "CPP-SEM-002";
        d.rule_name = "cpp-sem-clang-diagnostic";
        d.severity = (flag == "-Wformat-security" || flag == "-Wreturn-stack-address" ||
                      flag == "-Wuse-after-free" || flag == "-Wsizeof-pointer-memaccess")
                         ? "error"
                         : "warning";
        d.start = start;
        d.end = end;
        d.message = "Clang semantic diagnostic (" + flag + "): " + msg;
        d.type_proof = "clang_sema:" + flag;
        out.push_back(std::move(d));
    }
}

static void analyze_single_file(
    const std::string& clang_bin,
    const fs::path& temp_dir,
    size_t idx,
    const std::string& rel_path,
    const std::string& src,
    std::vector<RunnerDiag>& out) {
    fs::path rel_fs(rel_path);
    std::string ext = rel_fs.extension().string();
    if (ext.empty()) ext = ".cpp";
    fs::path temp_file = temp_dir / ("unit_" + std::to_string(idx) + ext);
    {
        std::ofstream ofs(temp_file, std::ios::binary);
        ofs << src;
    }

    auto line_starts = compute_line_starts(src);
    std::string temp_file_str = temp_file.string();

    // Pass A: Clang semantic frontend diagnostics (-Wformat-security, -Wuninitialized, -Wreturn-stack-address, etc.)
    auto diag_res = run_process({
        clang_bin,
        "-fsyntax-only",
        "-std=c++20",
        "-Wall",
        "-Wextra",
        "-Wformat-security",
        "-Wuninitialized",
        "-Wreturn-stack-address",
        "-Wsizeof-pointer-memaccess",
        "-fno-color-diagnostics",
        temp_file_str,
    });
    parse_clang_stderr_diagnostics(diag_res.stderr_data, temp_file_str, rel_path, src, line_starts, out);

    // Pass B: Clang JSON AST dump for resolved CallExpr & CXXNewExpr analysis
    auto ast_res = run_process({
        clang_bin,
        "-fsyntax-only",
        "-std=c++20",
        "-Xclang",
        "-ast-dump=json",
        "-fno-color-diagnostics",
        temp_file_str,
    });
    if (!ast_res.stdout_data.empty()) {
        JsonParser parser(ast_res.stdout_data);
        JsonValue root;
        if (parser.parse_value(root)) {
            std::string current_file;
            walk_tu_decls(root, current_file, temp_file_str, rel_path, src, line_starts, out);
        }
    }
}

static std::string serialize_response(
    const std::vector<RunnerDiag>& diags,
    uint64_t elapsed_ms,
    const std::string& clang_version) {
    std::ostringstream oss;
    oss << "{\"diagnostics\":[";
    for (size_t i = 0; i < diags.size(); ++i) {
        const auto& d = diags[i];
        if (i > 0) oss << ",";
        oss << "{\"path\":" << json_escape(d.path)
            << ",\"rule_id\":" << json_escape(d.rule_id)
            << ",\"rule_name\":" << json_escape(d.rule_name)
            << ",\"severity\":" << json_escape(d.severity)
            << ",\"start\":" << d.start
            << ",\"end\":" << d.end
            << ",\"message\":" << json_escape(d.message)
            << ",\"type_proof\":" << json_escape(d.type_proof);
        if (d.fix.has_value()) {
            const auto& fx = *d.fix;
            oss << ",\"fix\":{\"title\":" << json_escape(fx.title)
                << ",\"applicability\":" << json_escape(fx.applicability)
                << ",\"edits\":[";
            for (size_t j = 0; j < fx.edits.size(); ++j) {
                if (j > 0) oss << ",";
                oss << "{\"start\":" << fx.edits[j].start
                    << ",\"end\":" << fx.edits[j].end
                    << ",\"replacement\":" << json_escape(fx.edits[j].replacement) << "}";
            }
            oss << "]}";
        }
        oss << "}";
    }
    oss << "],\"elapsed_ms\":" << elapsed_ms
        << ",\"clang_version\":" << json_escape(clang_version) << "}\n";
    return oss.str();
}

static int run_self_test(const std::string& clang_bin, const std::string& clang_version) {
    if (clang_version.empty()) {
        std::cerr << "FAIL: clang++ not available at " << clang_bin << "\n";
        return 1;
    }
    char tmpl[] = "/tmp/riffty-cpp-selftest-XXXXXX";
    char* created = mkdtemp(tmpl);
    if (!created) {
        std::cerr << "FAIL: mkdtemp failed\n";
        return 1;
    }
    fs::path temp_dir(created);

    const std::string fixture = R"CPP(
#include <cstdio>
struct EVP_MD {};
const EVP_MD* EVP_md5();
#define WEAK_DIGEST() EVP_md5()

int* self_test_fn(const char* user_fmt) {
    const EVP_MD* m = WEAK_DIGEST();
    (void)m;
    std::printf(user_fmt);
    int* leaked = new int(42);
    return leaked;
}
)CPP";

    auto t0 = std::chrono::steady_clock::now();
    std::vector<RunnerDiag> diags;
    analyze_single_file(clang_bin, temp_dir, 0, "selftest.cpp", fixture, diags);
    auto elapsed = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count());

    std::error_code ec;
    fs::remove_all(temp_dir, ec);

    bool has_sem1 = false, has_sem2 = false, has_sem3 = false;
    for (const auto& d : diags) {
        if (d.rule_id == "CPP-SEM-001") has_sem1 = true;
        if (d.rule_id == "CPP-SEM-002") has_sem2 = true;
        if (d.rule_id == "CPP-SEM-003") has_sem3 = true;
    }

    std::cout << "{\"self_test\":" << ((has_sem1 && has_sem2 && has_sem3) ? "true" : "false")
              << ",\"clang_bin\":" << json_escape(clang_bin)
              << ",\"clang_version\":" << json_escape(clang_version)
              << ",\"diagnostics_count\":" << diags.size()
              << ",\"cpp_sem_001\":" << (has_sem1 ? "true" : "false")
              << ",\"cpp_sem_002\":" << (has_sem2 ? "true" : "false")
              << ",\"cpp_sem_003\":" << (has_sem3 ? "true" : "false")
              << ",\"elapsed_ms\":" << elapsed << "}\n";

    return (has_sem1 && has_sem2 && has_sem3) ? 0 : 1;
}

int main(int argc, char** argv) {
    std::string clang_bin = find_clang_binary();
    std::string clang_version = detect_clang_version(clang_bin);

    for (int i = 1; i < argc; ++i) {
        if (std::string(argv[i]) == "--self-test") {
            return run_self_test(clang_bin, clang_version);
        }
    }

    if (clang_version.empty()) {
        std::cerr << "riffty-cpp-runner: clang++ not found (" << clang_bin << ")\n";
        return 1;
    }

    std::ostringstream stdin_buf;
    stdin_buf << std::cin.rdbuf();
    std::string input_str = stdin_buf.str();

    JsonParser parser(input_str);
    JsonValue req;
    if (!parser.parse_value(req) || !req.is_object()) {
        std::cerr << "riffty-cpp-runner: invalid JSON request on stdin\n";
        return 1;
    }

    char tmpl[] = "/tmp/riffty-cpp-runner-XXXXXX";
    char* created = mkdtemp(tmpl);
    if (!created) {
        std::cerr << "riffty-cpp-runner: failed to create temp directory\n";
        return 1;
    }
    fs::path temp_dir(created);

    auto t0 = std::chrono::steady_clock::now();
    std::vector<RunnerDiag> diagnostics;

    if (const auto* files = req.get("files"); files && files->is_array()) {
        size_t idx = 0;
        for (const auto& f : files->as_array()) {
            std::string path = f.get_str("path");
            std::string source = f.get_str("source");
            if (!path.empty()) {
                analyze_single_file(clang_bin, temp_dir, idx++, path, source, diagnostics);
            }
        }
    }

    auto elapsed_ms = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count());

    std::error_code ec;
    fs::remove_all(temp_dir, ec);

    std::cout << serialize_response(diagnostics, elapsed_ms, clang_version);
    return 0;
}

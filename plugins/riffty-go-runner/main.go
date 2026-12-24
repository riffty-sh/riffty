package main

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/constant"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"os"
	"runtime"
	"sort"
	"strings"
	"time"
)

type InputFile struct {
	Path   string `json:"path"`
	Source string `json:"source"`
}

type AnalyzeRequest struct {
	Files []InputFile `json:"files"`
	Root  string      `json:"root"`
}

type Edit struct {
	Start       int    `json:"start"`
	End         int    `json:"end"`
	Replacement string `json:"replacement"`
}

type Fix struct {
	Title         string `json:"title"`
	Applicability string `json:"applicability"`
	Edits         []Edit `json:"edits"`
}

type Diagnostic struct {
	Path      string `json:"path"`
	RuleID    string `json:"rule_id"`
	RuleName  string `json:"rule_name"`
	Severity  string `json:"severity"`
	Start     int    `json:"start"`
	End       int    `json:"end"`
	Message   string `json:"message"`
	TypeProof string `json:"type_proof,omitempty"`
	Fix       *Fix   `json:"fix,omitempty"`
}

type AnalyzeResponse struct {
	Diagnostics []Diagnostic `json:"diagnostics"`
	ElapsedMs   int64        `json:"elapsed_ms"`
	GoVersion   string       `json:"go_version"`
}

func main() {
	raw, err := io.ReadAll(os.Stdin)
	if err != nil {
		fmt.Fprintf(os.Stderr, "riffty-go-runner: failed to read stdin: %v\n", err)
		os.Exit(1)
	}
	var req AnalyzeRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		fmt.Fprintf(os.Stderr, "riffty-go-runner: invalid JSON request: %v\n", err)
		os.Exit(1)
	}

	resp := Analyze(req)
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(resp); err != nil {
		fmt.Fprintf(os.Stderr, "riffty-go-runner: failed to encode response: %v\n", err)
		os.Exit(1)
	}
}

// Analyze runs deterministic go/types semantic checks (GO-SEM-001..003) on all request files.
func Analyze(req AnalyzeRequest) AnalyzeResponse {
	startTime := time.Now()
	var allDiags []Diagnostic

	// Group files by package directory so multi-file packages type-check together,
	// falling back to per-file checking when packages differ.
	byPkg := make(map[string][]InputFile)
	var pkgKeys []string
	for _, f := range req.Files {
		if isIgnoredGoPath(f.Path) {
			continue
		}
		key := dirOf(f.Path)
		if _, exists := byPkg[key]; !exists {
			pkgKeys = append(pkgKeys, key)
		}
		byPkg[key] = append(byPkg[key], f)
	}
	sort.Strings(pkgKeys)

	imp := importer.Default()

	for _, key := range pkgKeys {
		group := byPkg[key]
		fset := token.NewFileSet()
		var astFiles []*ast.File
		fileByAst := make(map[*ast.File]InputFile, len(group))

		for _, inf := range group {
			af, err := parser.ParseFile(fset, inf.Path, inf.Source, parser.ParseComments)
			if err != nil && af == nil {
				continue
			}
			astFiles = append(astFiles, af)
			fileByAst[af] = inf
		}
		if len(astFiles) == 0 {
			continue
		}

		info := &types.Info{
			Types:      make(map[ast.Expr]types.TypeAndValue),
			Defs:       make(map[*ast.Ident]types.Object),
			Uses:       make(map[*ast.Ident]types.Object),
			Selections: make(map[*ast.SelectorExpr]*types.Selection),
		}
		cfg := &types.Config{
			Importer: imp,
			Error:    func(error) {}, // Partial type-checking stays deterministic even with unresolved external pkgs.
		}
		_, _ = cfg.Check(key, fset, astFiles, info)

		for _, af := range astFiles {
			inf := fileByAst[af]
			lines := strings.Split(inf.Source, "\n")
			diags := analyzeFile(fset, af, inf, lines, info)
			allDiags = append(allDiags, diags...)
		}
	}

	sort.Slice(allDiags, func(i, j int) bool {
		if allDiags[i].Path != allDiags[j].Path {
			return allDiags[i].Path < allDiags[j].Path
		}
		if allDiags[i].Start != allDiags[j].Start {
			return allDiags[i].Start < allDiags[j].Start
		}
		if allDiags[i].End != allDiags[j].End {
			return allDiags[i].End < allDiags[j].End
		}
		return allDiags[i].RuleID < allDiags[j].RuleID
	})

	if allDiags == nil {
		allDiags = []Diagnostic{}
	}

	return AnalyzeResponse{
		Diagnostics: allDiags,
		ElapsedMs:   time.Since(startTime).Milliseconds(),
		GoVersion:   runtime.Version(),
	}
}

func dirOf(p string) string {
	norm := strings.ReplaceAll(p, "\\", "/")
	idx := strings.LastIndex(norm, "/")
	if idx <= 0 {
		return "."
	}
	return norm[:idx]
}

func isIgnoredGoPath(p string) bool {
	norm := strings.ReplaceAll(p, "\\", "/")
	return strings.HasSuffix(norm, "_test.go") ||
		strings.Contains(norm, "/vendor/") ||
		strings.HasPrefix(norm, "vendor/") ||
		strings.Contains(norm, "/testdata/") ||
		strings.HasPrefix(norm, "testdata/") ||
		strings.HasSuffix(norm, ".pb.go")
}

func isSuppressed(lines []string, line1Based int, ruleID string) bool {
	check := func(idx int) bool {
		if idx < 0 || idx >= len(lines) {
			return false
		}
		text := lines[idx]
		pos := strings.Index(text, "riffty:")
		if pos < 0 {
			return false
		}
		rest := text[pos+len("riffty:"):]
		ig := strings.Index(rest, "ignore")
		if ig < 0 {
			return false
		}
		after := strings.TrimSpace(rest[ig+len("ignore"):])
		if strings.HasPrefix(after, "[") {
			if end := strings.Index(after, "]"); end > 1 {
				ids := strings.Split(after[1:end], ",")
				for _, id := range ids {
					t := strings.TrimSpace(id)
					if t == "*" || strings.EqualFold(t, ruleID) {
						return true
					}
				}
				return false
			}
		}
		return true
	}
	return check(line1Based-1) || check(line1Based-2)
}

func nodeByteRange(fset *token.FileSet, n ast.Node) (int, int, int) {
	tf := fset.File(n.Pos())
	if tf == nil {
		return 0, 0, 1
	}
	start := tf.Offset(n.Pos())
	end := tf.Offset(n.End())
	line := tf.Line(n.Pos())
	return start, end, line
}

func isTLSConfigType(t types.Type) bool {
	if t == nil {
		return false
	}
	if ptr, ok := t.(*types.Pointer); ok {
		t = ptr.Elem()
	}
	named, ok := t.(*types.Named)
	if !ok {
		return false
	}
	obj := named.Obj()
	if obj == nil || obj.Pkg() == nil {
		return false
	}
	return obj.Pkg().Path() == "crypto/tls" && obj.Name() == "Config"
}

func isHTTPResponseType(t types.Type) bool {
	if t == nil {
		return false
	}
	if ptr, ok := t.(*types.Pointer); ok {
		t = ptr.Elem()
	}
	named, ok := t.(*types.Named)
	if !ok {
		return false
	}
	obj := named.Obj()
	if obj == nil || obj.Pkg() == nil {
		return false
	}
	return obj.Pkg().Path() == "net/http" && obj.Name() == "Response"
}

func isErrorType(t types.Type) bool {
	if t == nil {
		return false
	}
	errType := types.Universe.Lookup("error").Type()
	if types.Identical(t, errType) {
		return true
	}
	if iface, ok := errType.Underlying().(*types.Interface); ok {
		return types.Implements(t, iface)
	}
	return false
}

func hasErrorReturn(t types.Type) bool {
	if t == nil {
		return false
	}
	if isErrorType(t) {
		return true
	}
	if tup, ok := t.(*types.Tuple); ok {
		for i := 0; i < tup.Len(); i++ {
			if isErrorType(tup.At(i).Type()) {
				return true
			}
		}
	}
	return false
}

func implementsCloser(t types.Type) bool {
	if t == nil {
		return false
	}
	// Check method set for `Close() error` without needing to import `io` explicitly.
	mset := types.NewMethodSet(t)
	sel := mset.Lookup(nil, "Close")
	if sel == nil {
		return false
	}
	sig, ok := sel.Type().(*types.Signature)
	if !ok {
		return false
	}
	return sig.Params().Len() == 0 && sig.Results().Len() == 1 && isErrorType(sig.Results().At(0).Type())
}

func exprIsTrue(expr ast.Expr, info *types.Info, trueVars map[types.Object]bool) (isTrue bool, isDirectLiteral bool) {
	if id, ok := expr.(*ast.Ident); ok {
		if id.Name == "true" {
			return true, true
		}
		if obj := info.Uses[id]; obj != nil && trueVars[obj] {
			return true, false
		}
	}
	if tv, ok := info.Types[expr]; ok && tv.Value != nil && tv.Value.Kind() == constant.Bool {
		if constant.BoolVal(tv.Value) {
			return true, false
		}
	}
	return false, false
}

func analyzeFile(
	fset *token.FileSet,
	af *ast.File,
	inf InputFile,
	lines []string,
	info *types.Info,
) []Diagnostic {
	var diags []Diagnostic

	// Collect package-level and local bool variables initialized to true (for GO-SEM-001 indirection).
	trueVars := make(map[types.Object]bool)
	ast.Inspect(af, func(n ast.Node) bool {
		switch stmt := n.(type) {
		case *ast.ValueSpec:
			for i, name := range stmt.Names {
				if i < len(stmt.Values) {
					if ok, _ := exprIsTrue(stmt.Values[i], info, trueVars); ok {
						if obj := info.Defs[name]; obj != nil {
							trueVars[obj] = true
						}
					}
				}
			}
		case *ast.AssignStmt:
			if len(stmt.Lhs) == len(stmt.Rhs) {
				for i, lhs := range stmt.Lhs {
					if id, ok := lhs.(*ast.Ident); ok {
						if isT, _ := exprIsTrue(stmt.Rhs[i], info, trueVars); isT {
							if obj := info.Defs[id]; obj != nil {
								trueVars[obj] = true
							} else if obj := info.Uses[id]; obj != nil {
								trueVars[obj] = true
							}
						}
					}
				}
			}
		}
		return true
	})

	// GO-SEM-001: Type-checked crypto/tls.Config InsecureSkipVerify = true (direct or via typed variable/indirection).
	ast.Inspect(af, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CompositeLit:
			litType := info.TypeOf(node)
			if !isTLSConfigType(litType) {
				return true
			}
			for _, elt := range node.Elts {
				kv, ok := elt.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				keyIdent, ok := kv.Key.(*ast.Ident)
				if !ok || keyIdent.Name != "InsecureSkipVerify" {
					continue
				}
				if isT, isLit := exprIsTrue(kv.Value, info, trueVars); isT {
					start, end, line := nodeByteRange(fset, kv)
					if isSuppressed(lines, line, "GO-SEM-001") {
						continue
					}
					var fix *Fix
					if isLit {
						vs, ve, _ := nodeByteRange(fset, kv.Value)
						fix = &Fix{
							Title:         "Set InsecureSkipVerify to false",
							Applicability: "safe",
							Edits: []Edit{{
								Start:       vs,
								End:         ve,
								Replacement: "false",
							}},
						}
					}
					diags = append(diags, Diagnostic{
						Path:      inf.Path,
						RuleID:    "GO-SEM-001",
						RuleName:  "go-sem-tls-insecure-skip-verify",
						Severity:  "error",
						Start:     start,
						End:       end,
						Message:   "Type-checked `crypto/tls.Config` disables TLS certificate verification (`InsecureSkipVerify: true`, CWE-295).",
						TypeProof: fmt.Sprintf("go/types resolved composite literal to %s", litType.String()),
						Fix:       fix,
					})
				}
			}

		case *ast.AssignStmt:
			if node.Tok != token.ASSIGN || len(node.Lhs) != len(node.Rhs) {
				return true
			}
			for i, lhs := range node.Lhs {
				sel, ok := lhs.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "InsecureSkipVerify" {
					continue
				}
				recvType := info.TypeOf(sel.X)
				if !isTLSConfigType(recvType) {
					continue
				}
				if isT, isLit := exprIsTrue(node.Rhs[i], info, trueVars); isT {
					start, end, line := nodeByteRange(fset, node)
					if isSuppressed(lines, line, "GO-SEM-001") {
						continue
					}
					var fix *Fix
					if isLit {
						vs, ve, _ := nodeByteRange(fset, node.Rhs[i])
						fix = &Fix{
							Title:         "Set InsecureSkipVerify to false",
							Applicability: "safe",
							Edits: []Edit{{
								Start:       vs,
								End:         ve,
								Replacement: "false",
							}},
						}
					}
					diags = append(diags, Diagnostic{
						Path:      inf.Path,
						RuleID:    "GO-SEM-001",
						RuleName:  "go-sem-tls-insecure-skip-verify",
						Severity:  "error",
						Start:     start,
						End:       end,
						Message:   "Type-checked `crypto/tls.Config` disables TLS certificate verification via assignment (`InsecureSkipVerify = true`, CWE-295).",
						TypeProof: fmt.Sprintf("go/types resolved receiver %s to %s", exprString(sel.X), recvType.String()),
						Fix:       fix,
					})
				}
			}
		}
		return true
	})

	// GO-SEM-002: Type-checked unchecked error return value on standalone call expression statements.
	ast.Inspect(af, func(n ast.Node) bool {
		exprStmt, ok := n.(*ast.ExprStmt)
		if !ok {
			return true
		}
		call, ok := exprStmt.X.(*ast.CallExpr)
		if !ok {
			return true
		}
		if isBenignFmtPrint(call, info) {
			return true
		}
		tv, ok := info.Types[call]
		if !ok || !hasErrorReturn(tv.Type) {
			return true
		}
		start, end, line := nodeByteRange(fset, call)
		if isSuppressed(lines, line, "GO-SEM-002") {
			return true
		}
		diags = append(diags, Diagnostic{
			Path:      inf.Path,
			RuleID:    "GO-SEM-002",
			RuleName:  "go-sem-unchecked-error",
			Severity:  "warning",
			Start:     start,
			End:       end,
			Message:   fmt.Sprintf("Unchecked `error` return value from `%s(...)`; handle or explicitly propagate the error.", exprString(call.Fun)),
			TypeProof: fmt.Sprintf("go/types resolved call result type to %s", tv.Type.String()),
		})
		return true
	})

	// GO-SEM-003: Type-checked unclosed *http.Response.Body or io.Closer in function scope.
	ast.Inspect(af, func(n ast.Node) bool {
		var body *ast.BlockStmt
		switch fn := n.(type) {
		case *ast.FuncDecl:
			body = fn.Body
		case *ast.FuncLit:
			body = fn.Body
		default:
			return true
		}
		if body == nil {
			return true
		}
		diags = append(diags, checkUnclosedResources(fset, body, inf, lines, info)...)
		return true
	})

	return diags
}

func isBenignFmtPrint(call *ast.CallExpr, info *types.Info) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	if !ok {
		return false
	}
	pkgName, ok := info.Uses[id].(*types.PkgName)
	if !ok || pkgName.Imported().Path() != "fmt" {
		return false
	}
	return sel.Sel.Name == "Print" || sel.Sel.Name == "Printf" || sel.Sel.Name == "Println"
}

func exprString(e ast.Expr) string {
	switch v := e.(type) {
	case *ast.Ident:
		return v.Name
	case *ast.SelectorExpr:
		return exprString(v.X) + "." + v.Sel.Name
	default:
		return "expr"
	}
}

type trackedResource struct {
	obj       types.Object
	ident     *ast.Ident
	kind      string // "http_response" or "io_closer"
	typeStr   string
	closed    bool
	escaped   bool
}

func checkUnclosedResources(
	fset *token.FileSet,
	body *ast.BlockStmt,
	inf InputFile,
	lines []string,
	info *types.Info,
) []Diagnostic {
	resources := make(map[types.Object]*trackedResource)
	var order []types.Object

	// Pass 1: find variables assigned from calls returning *http.Response or io.Closer.
	ast.Inspect(body, func(n ast.Node) bool {
		assign, ok := n.(*ast.AssignStmt)
		if !ok || len(assign.Rhs) != 1 {
			return true
		}
		if _, isCall := assign.Rhs[0].(*ast.CallExpr); !isCall {
			return true
		}
		if len(assign.Lhs) == 0 {
			return true
		}
		id, ok := assign.Lhs[0].(*ast.Ident)
		if !ok || id.Name == "_" {
			return true
		}
		obj := info.Defs[id]
		if obj == nil {
			obj = info.Uses[id]
		}
		if obj == nil {
			return true
		}
		t := obj.Type()
		if isHTTPResponseType(t) {
			if _, exists := resources[obj]; !exists {
				resources[obj] = &trackedResource{
					obj:     obj,
					ident:   id,
					kind:    "http_response",
					typeStr: t.String(),
				}
				order = append(order, obj)
			}
		} else if implementsCloser(t) {
			if _, exists := resources[obj]; !exists {
				resources[obj] = &trackedResource{
					obj:     obj,
					ident:   id,
					kind:    "io_closer",
					typeStr: t.String(),
				}
				order = append(order, obj)
			}
		}
		return true
	})

	if len(resources) == 0 {
		return nil
	}

	// Pass 2: detect Close() calls, returns, or passing the resource to another function.
	ast.Inspect(body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CallExpr:
			if sel, ok := node.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Close" {
				// Direct: f.Close()
				if id, ok := sel.X.(*ast.Ident); ok {
					if tr := resources[info.Uses[id]]; tr != nil {
						tr.closed = true
					}
				}
				// HTTP response: resp.Body.Close()
				if bodySel, ok := sel.X.(*ast.SelectorExpr); ok && bodySel.Sel.Name == "Body" {
					if id, ok := bodySel.X.(*ast.Ident); ok {
						if tr := resources[info.Uses[id]]; tr != nil {
							tr.closed = true
						}
					}
				}
			}
			// If resource (or resp.Body) is passed as an argument to another function, treat as escaped/handled.
			for _, arg := range node.Args {
				if id, ok := arg.(*ast.Ident); ok {
					if tr := resources[info.Uses[id]]; tr != nil {
						tr.escaped = true
					}
				}
			}
		case *ast.ReturnStmt:
			for _, res := range node.Results {
				if id, ok := res.(*ast.Ident); ok {
					if tr := resources[info.Uses[id]]; tr != nil {
						tr.escaped = true
					}
				}
			}
		}
		return true
	})

	var out []Diagnostic
	for _, obj := range order {
		tr := resources[obj]
		if tr.closed || tr.escaped {
			continue
		}
		start, end, line := nodeByteRange(fset, tr.ident)
		if isSuppressed(lines, line, "GO-SEM-003") {
			continue
		}
		msg := fmt.Sprintf("`io.Closer` resource `%s` is never closed in this function; call `defer %s.Close()`.", tr.ident.Name, tr.ident.Name)
		if tr.kind == "http_response" {
			msg = fmt.Sprintf("HTTP response body `%s.Body` is never closed in this function; call `defer %s.Body.Close()` to prevent connection leaks.", tr.ident.Name, tr.ident.Name)
		}
		out = append(out, Diagnostic{
			Path:      inf.Path,
			RuleID:    "GO-SEM-003",
			RuleName:  "go-sem-unclosed-resource",
			Severity:  "warning",
			Start:     start,
			End:       end,
			Message:   msg,
			TypeProof: fmt.Sprintf("go/types resolved `%s` to %s", tr.ident.Name, tr.typeStr),
		})
	}
	return out
}

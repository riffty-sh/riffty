package main

import (
	"testing"
)

func TestGoSem001DirectAndIndirectTLSConfig(t *testing.T) {
	src := `package main

import "crypto/tls"

func direct() *tls.Config {
	return &tls.Config{InsecureSkipVerify: true}
}

func indirect(cfg *tls.Config) {
	disableVerify := true
	cfg.InsecureSkipVerify = disableVerify
}

func safe() *tls.Config {
	return &tls.Config{InsecureSkipVerify: false}
}
`
	resp := Analyze(AnalyzeRequest{
		Files: []InputFile{{Path: "tls.go", Source: src}},
		Root:  ".",
	})
	var sem001 []Diagnostic
	for _, d := range resp.Diagnostics {
		if d.RuleID == "GO-SEM-001" {
			sem001 = append(sem001, d)
		}
	}
	if len(sem001) != 2 {
		t.Fatalf("expected 2 GO-SEM-001 diagnostics (direct + indirect), got %d: %+v", len(sem001), sem001)
	}
	if sem001[0].Fix == nil || sem001[0].Fix.Applicability != "safe" {
		t.Fatalf("expected safe autofix on direct literal, got %+v", sem001[0].Fix)
	}
	if sem001[1].TypeProof == "" {
		t.Fatalf("expected non-empty type_proof on indirect assignment")
	}
}

func TestGoSem002UncheckedError(t *testing.T) {
	src := `package main

import (
	"fmt"
	"os"
)

func doWork() error { return nil }

func bad() {
	os.Remove("/tmp/demo")
	doWork()
	fmt.Println("benign")
}

func good() error {
	if err := doWork(); err != nil {
		return err
	}
	return nil
}
`
	resp := Analyze(AnalyzeRequest{
		Files: []InputFile{{Path: "err.go", Source: src}},
		Root:  ".",
	})
	var sem002 []Diagnostic
	for _, d := range resp.Diagnostics {
		if d.RuleID == "GO-SEM-002" {
			sem002 = append(sem002, d)
		}
	}
	if len(sem002) != 2 {
		t.Fatalf("expected 2 GO-SEM-002 diagnostics (os.Remove + doWork), got %d: %+v", len(sem002), sem002)
	}
}

func TestGoSem003UnclosedHTTPResponseAndCloser(t *testing.T) {
	src := `package main

import (
	"net/http"
	"os"
)

func leakHTTP() error {
	resp, err := http.Get("https://example.com")
	if err != nil {
		return err
	}
	_ = resp.StatusCode
	return nil
}

func closedHTTP() error {
	resp, err := http.Get("https://example.com")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return nil
}

func leakFile() error {
	f, err := os.Open("go.mod")
	if err != nil {
		return err
	}
	_ = f.Name()
	return nil
}
`
	resp := Analyze(AnalyzeRequest{
		Files: []InputFile{{Path: "res.go", Source: src}},
		Root:  ".",
	})
	var sem003 []Diagnostic
	for _, d := range resp.Diagnostics {
		if d.RuleID == "GO-SEM-003" {
			sem003 = append(sem003, d)
		}
	}
	if len(sem003) != 2 {
		t.Fatalf("expected 2 GO-SEM-003 diagnostics (leakHTTP + leakFile), got %d: %+v", len(sem003), sem003)
	}
}

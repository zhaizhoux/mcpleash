package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestCLIVersionAndDemo(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"version"}, strings.NewReader(""), &out, &errBuf); code != 0 || !strings.Contains(out.String(), "mcpleash v") {
		t.Fatalf("version failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"demo"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("demo failed: code=%d err=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "1 ALLOWED | 3 BLOCKED") || !strings.Contains(out.String(), "2 dangerous hidden") {
		t.Fatalf("unexpected demo output:\n%s", out.String())
	}
}

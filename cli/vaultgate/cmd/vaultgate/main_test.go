package main

import "testing"

func TestAPIBasePrecedence(t *testing.T) {
	t.Setenv("VAULTGATE_API", "https://api.example.jp/")
	if got := apiBase(""); got != "https://api.example.jp" {
		t.Fatalf("expected trimmed env URL, got %q", got)
	}
	if got := apiBase("http://127.0.0.1:9090/"); got != "http://127.0.0.1:9090" {
		t.Fatalf("expected override URL, got %q", got)
	}
}

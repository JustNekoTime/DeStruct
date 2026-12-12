package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolveRecompileEntryFromManifest(t *testing.T) {
	dir := t.TempDir()
	data := `{"entry":9500960,"entry_name":"sub_90f920","init_array":10655840,"init_array_size":2424,"init_array_symbol":"ds_init_array"}`
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
	name, sym, count, source := resolveRecompileEntry(dir, "")
	if name != "sub_90f920" || sym != "ds_init_array" || count != 303 || source != "manifest.json" {
		t.Fatalf("resolve = (%q,%q,%d,%q)", name, sym, count, source)
	}
	name, _, _, _ = resolveRecompileEntry(dir, "0x952200")
	if name != "sub_952200" {
		t.Fatalf("numeric --entry resolved to %q", name)
	}
	name, sym, count, _ = resolveRecompileEntry(dir, "none")
	if name != "" || sym != "" || count != 0 {
		t.Fatalf("--entry none returned (%q,%q,%d)", name, sym, count)
	}
}

func TestWriteRecompileEntry(t *testing.T) {
	dir := t.TempDir()
	if err := writeRecompileEntry(dir, "sub_90f920", "ds_init_array", 2); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "ds_entry.c"))
	if err != nil {
		t.Fatal(err)
	}
	src := string(data)
	for _, want := range []string{
		"extern uint64_t sub_90f920(",
		"ds_argc = argc;",
		"ext___libc_init(",
		"((uintptr_t *)(void *)ds_init_array)[i]",
		"return (int)sub_90f920(",
	} {
		if !strings.Contains(src, want) {
			t.Fatalf("entry wrapper missing %q:\n%s", want, src)
		}
	}
}

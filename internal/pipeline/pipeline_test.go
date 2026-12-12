package pipeline

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/destruct/destruct/internal/native"
)

// TestWithDiscoveredFunctions covers the fix for a real (if minor)
// output-consistency bug: a call from one .eh_frame_hdr-discovered,
// unnamed function to another was resolving through buildCall's own
// generic "func_<address>" placeholder instead of the SAME
// "sub_<address>" name that function is actually decompiled under as
// its own top-level entry - two different spellings for the identical
// "no real name" situation. Deliberately tested in isolation (no real
// ELF file needed at all) rather than only via a full end-to-end
// decompile, since a real fixture large enough to exercise this path
// (test/arm64.sh, a fully stripped ~9000-function executable) is slow
// to run repeatedly.
func TestWithDiscoveredFunctions(t *testing.T) {
	base := func(addr uint64) (string, bool) {
		if addr == 0x100 {
			return "real_symbol", true
		}
		return "", false
	}
	discovered := []native.DiscoveredFunction{
		{Addr: 0x200, Size: 16},
		{Addr: 0x300, Size: 32},
	}

	candidates, resolver := withDiscoveredFunctions(discovered, base)

	if len(candidates) != 2 {
		t.Fatalf("expected 2 candidates, got %d: %v", len(candidates), candidates)
	}
	if candidates[0].addr != 0x200 || candidates[0].name != "sub_200" || candidates[0].size != 16 {
		t.Errorf("expected candidate 0 to be {addr:0x200, size:16, name:\"sub_200\"}, got %+v", candidates[0])
	}
	if candidates[1].addr != 0x300 || candidates[1].name != "sub_300" || candidates[1].size != 32 {
		t.Errorf("expected candidate 1 to be {addr:0x300, size:32, name:\"sub_300\"}, got %+v", candidates[1])
	}

	if name, ok := resolver(0x100); !ok || name != "real_symbol" {
		t.Errorf("expected a real symbol to still take priority over a discovered one, got %q, ok=%v", name, ok)
	}
	if name, ok := resolver(0x200); !ok || name != "sub_200" {
		t.Errorf("expected the discovered function's own \"sub_<address>\" name (matching its declaration), got %q, ok=%v", name, ok)
	}
	if name, ok := resolver(0x300); !ok || name != "sub_300" {
		t.Errorf("expected the discovered function's own \"sub_<address>\" name (matching its declaration), got %q, ok=%v", name, ok)
	}
	if _, ok := resolver(0x999); ok {
		t.Errorf("expected an address that's neither a real symbol nor a discovered function to remain unresolved")
	}
}

func TestMergeDWARFCandidates(t *testing.T) {
	info, err := native.LoadDWARF("../native/testdata/dwarf-aarch64.o")
	if err != nil {
		t.Fatalf("LoadDWARF: %v", err)
	}
	candidates := []funcCandidate{{addr: 0x28, size: 0x28, name: "sub_28"}}
	merged := mergeDWARFCandidates(candidates, info)

	if len(merged) != 2 {
		t.Fatalf("merged candidates = %d, want 2: %+v", len(merged), merged)
	}
	if merged[0].addr != 0 || merged[0].name != "add" {
		t.Fatalf("merged[0] = %+v, want add at 0", merged[0])
	}
	if len(merged[0].params) != 2 || merged[0].params[0] != "a" || merged[0].paramTypes[0] != "int32_t" {
		t.Fatalf("add params = %+v / %+v, want a:int32_t,b:int32_t", merged[0].params, merged[0].paramTypes)
	}
	if merged[1].name != "main" || merged[1].sourceLine != 2 {
		t.Fatalf("merged[1] = %+v, want main with source line 2", merged[1])
	}
}

func TestExtractLibappArchiveLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "oversize.apk")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w := zip.NewWriter(f)
	entry, err := w.Create("lib/arm64-v8a/libapp.so")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := entry.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	central := bytes.LastIndex(data, []byte("PK\x01\x02"))
	if central < 0 {
		t.Fatal("missing zip central directory")
	}
	binary.LittleEndian.PutUint32(data[central+24:], 0xffffffff)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	p := New(Options{Input: path})
	if _, err := p.extractLibapp(context.Background(), path); err == nil {
		t.Fatal("extract accepted oversized entry")
	}
}

func TestWriteFunctionLocation(t *testing.T) {
	var out bytes.Buffer
	writeFunctionLocation(&out, funcCandidate{addr: 0x7f123400}, []native.DetailedInstruction{
		{Address: 0x7f123404},
	})
	if got, want := out.String(), "// ELF function entry VA: 0x7f123400\n// First decoded instruction VA: 0x7f123404\n"; got != want {
		t.Fatalf("location comments = %q, want %q", got, want)
	}
	out.Reset()
	writeFunctionLocation(&out, funcCandidate{addr: 0}, nil)
	if got := out.String(); got != "// ELF function entry VA: 0x0\n" {
		t.Fatalf("zero-address function location = %q", got)
	}

	out.Reset()
	writeFunctionLocation(&out, funcCandidate{addr: 0x1234, sourceFile: "/src/app.c", sourceLine: 12}, nil)
	if got, want := out.String(), "// Source: app.c:12\n// ELF function entry VA: 0x1234\n"; got != want {
		t.Fatalf("source location comments = %q, want %q", got, want)
	}
}

// TestNormalizedExt verifies that extension dispatch is case-insensitive at
// the pipeline boundary, so .JAR/.Apk/.SO behave like their lowercase forms.
func TestNormalizedExt(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"app.JAR", ".jar"},
		{"app.Apk", ".apk"},
		{"lib.SO", ".so"},
		{"lib.ELF", ".elf"},
		{"classes.DEX", ".dex"},
		{"noext", ""},
	} {
		p := &Pipeline{opts: Options{Input: tc.in}}
		if got := p.ext(); got != tc.want {
			t.Errorf("ext(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// TestValidateInputSignature covers the cheap boundary-level magic checks:
// zip containers (JAR/APK) and ELF shared objects are verified before any
// parser runs, while formats without a cheap magic check pass through.
func TestValidateInputSignature(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}

	valid := map[string]string{
		"ok.jar":    string([]byte{'P', 'K', 0x03, 0x04, 'r', 'e', 's', 't'}),
		"OK.JAR":    string([]byte{'P', 'K', 0x03, 0x04, 'r', 'e', 's', 't'}),
		"ok.apk":    string([]byte{'P', 'K', 0x03, 0x04, 'r', 'e', 's', 't'}),
		"ok.so":     string(append([]byte{0x7f, 'E', 'L', 'F'}, make([]byte, 4)...)),
		"ok.elf":    string(append([]byte{0x7f, 'E', 'L', 'F'}, make([]byte, 4)...)),
		"plain.dex": "dex\n035",
	}
	for name, data := range valid {
		p := &Pipeline{opts: Options{Input: write(name, []byte(data))}}
		if err := p.validateInputSignature(); err != nil {
			t.Errorf("%s rejected: %v", name, err)
		}
	}

	invalid := map[string]string{
		"bad.jar":   "not a zip",
		"bad.so":    "MZ\x90\x00",
		"tiny.apk":  "PK",
		"empty.jar": "",
	}
	for name, data := range invalid {
		p := &Pipeline{opts: Options{Input: write(name, []byte(data))}}
		if err := p.validateInputSignature(); err == nil {
			t.Errorf("expected signature failure for %s", name)
		}
	}
}

func TestDecompileJARPreservesNestedClasses(t *testing.T) {
	const base = "com/aitechnologydev/nestloader/gui/AccountManagerScreen"
	fixture, err := zip.OpenReader("../jvm/testdata/NestLoader.jar")
	if err != nil {
		t.Fatal(err)
	}
	defer fixture.Close()
	entries := make(map[string]*zip.File)
	for _, entry := range fixture.File {
		entries[entry.Name] = entry
	}

	tests := []struct {
		name        string
		classes     []string
		outputClass string
		declaration string
	}{
		{"outer first", []string{base, base + "$Account"}, base, "class Account "},
		{"inner first", []string{base + "$Account", base}, base, "class Account "},
		{"missing outer", []string{base + "$Account"}, base + "$Account", "class AccountManagerScreen$Account "},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var archive bytes.Buffer
			w := zip.NewWriter(&archive)
			for _, class := range tt.classes {
				entry := entries[class+".class"]
				if entry == nil {
					t.Fatalf("fixture is missing %s.class", class)
				}
				if err := w.Copy(entry); err != nil {
					t.Fatal(err)
				}
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			input := filepath.Join(dir, "classes.jar")
			if err := os.WriteFile(input, archive.Bytes(), 0o600); err != nil {
				t.Fatal(err)
			}
			out := filepath.Join(dir, "java")
			if err := New(Options{Input: input, Output: out, Format: FormatJVM}).Run(); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(out, filepath.FromSlash(tt.outputClass+".java"))
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(data), tt.declaration) {
				t.Errorf("%s is missing %q", path, tt.declaration)
			}
			if tt.outputClass == base {
				inner := filepath.Join(out, filepath.FromSlash(base+"$Account.java"))
				if _, err := os.Stat(inner); !os.IsNotExist(err) {
					t.Errorf("expected the member only in its enclosing class, got stat error %v for %s", err, inner)
				}
			}
		})
	}
}

// TestRunContextCanceled verifies that an already-cancelled context makes
// RunContext return immediately (before creating output or touching the
// input), which is the signal path Ctrl-C / API timeouts rely on.
func TestRunContextCanceled(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "app.jar")
	f, err := os.Create(input)
	if err != nil {
		t.Fatal(err)
	}
	w := zip.NewWriter(f)
	if _, err := w.Create("A.class"); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	out := filepath.Join(dir, "out")
	p := New(Options{Input: input, Output: out, Format: FormatJVM})
	if err := p.RunContext(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("RunContext with cancelled ctx = %v, want context.Canceled", err)
	}
	if _, statErr := os.Stat(out); !os.IsNotExist(statErr) {
		t.Fatalf("output directory created despite cancellation (stat err = %v)", statErr)
	}
}

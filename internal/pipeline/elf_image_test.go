package pipeline

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/destruct/destruct/internal/native"
)

func TestBuildDataLayoutMapsSections(t *testing.T) {
	elf := &native.ELFParser{
		Data: []byte{0x41, 0x42, 0x43, 0x44},
		Sections: []native.SectionHeader{
			{
				SynthName: ".rodata",
				Type:      native.SHT_PROGBITS,
				Flags:     native.SHF_ALLOC,
				Addr:      0x1000,
				Offset:    0,
				Size:      4,
			},
			{
				SynthName: ".bss",
				Type:      native.SHT_NOBITS,
				Flags:     native.SHF_ALLOC | native.SHF_WRITE,
				Addr:      0x2000,
				Size:      0x100,
			},
		},
	}
	layout := buildDataLayout(elf)
	if len(layout.chunks) != 2 {
		t.Fatalf("chunks = %d, want 2", len(layout.chunks))
	}
	expr, ok := layout.lookup(0x1001)
	if !ok || !strings.Contains(expr, "ds_rodata + 0x1") {
		t.Fatalf("rodata lookup = %q, %v", expr, ok)
	}
	if _, ok := layout.lookup(0x3000); ok {
		t.Fatal("lookup accepted an address outside every section")
	}
	decls := strings.Join(layout.decls(), "\n")
	if !strings.Contains(decls, "extern const unsigned char ds_rodata[];") {
		t.Fatalf("rodata declaration is not const:\n%s", decls)
	}
	if !strings.Contains(decls, "extern unsigned char ds_bss[];") {
		t.Fatalf("bss declaration is missing/wrong:\n%s", decls)
	}
}

func TestWriteDataSectionsIsSelfContained(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "image.bin"), []byte("stale"), 0o644); err != nil {
		t.Fatal(err)
	}
	elf := &native.ELFParser{
		Data: []byte{0xde, 0xad, 0xbe, 0xef},
		Sections: []native.SectionHeader{{
			SynthName: ".rodata",
			Type:      native.SHT_PROGBITS,
			Flags:     native.SHF_ALLOC,
			Addr:      0x1000,
			Offset:    0,
			Size:      4,
		}},
	}
	layout := buildDataLayout(elf)
	if err := writeDataSections(dir, layout); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "image.bin")); !os.IsNotExist(err) {
		t.Fatalf("stale image.bin was not removed: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "ds_data_000.c"))
	if err != nil {
		t.Fatal(err)
	}
	src := string(data)
	for _, want := range []string{
		"const unsigned char ds_rodata[4]",
		"__attribute__((aligned(16)))",
		"0xde, 0xad, 0xbe, 0xef,",
	} {
		if !strings.Contains(src, want) {
			t.Fatalf("data object missing %q:\n%s", want, src)
		}
	}
}

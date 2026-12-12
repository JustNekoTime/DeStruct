package arm64lift

import (
	"strings"
	"testing"
)

// TestLiftJumpTableADROffsets covers the second AArch64 switch idiom:
// adr to a code base, ldrb/ldrh offsets from a separate table, add the
// scaled offset and branch. The two case bodies are inside the lifted
// range and start with BTI J, so the switch must replace the indirect
// branch rather than producing a DS_TARGET call.
func TestLiftJumpTableADROffsets(t *testing.T) {
	words := []uint32{
		0xd503245f, // bti c
		0x90000049, // adrp x9, 0x9000
		0x91040129, // add x9, x9, #0x100
		0x100000aa, // adr x10, 0x1020
		0x3868692b, // ldrb w11, [x9, x8]
		0x8b0b094a, // add x10, x10, x11, lsl #2
		0xd61f0140, // br x10
		0xd503201f, // nop
		0xd503249f, // bti j (case 0)
		0xd2800020, // mov x0, #1
		0xd65f03c0, // ret
		0xd503201f, // nop
		0xd503249f, // bti j (case 1)
		0xd2800040, // mov x0, #2
		0xd65f03c0, // ret
	}
	insns := disassembleWords(t, 0x1000, words)
	reader := func(addr uint64, n int) ([]byte, bool) {
		if addr == 0x9100 && n >= 1 {
			return []byte{0, 4}, true
		}
		if addr == 0x9101 && n >= 1 {
			return []byte{4}, true
		}
		return nil, false
	}
	stmts := LiftFunctionWithOptions(insns, nil, nil, nil, reader, LiftOptions{})
	out := renderForTest(stmts)
	for _, want := range []string{"switch (x8)", "case 0:", "case 1:", "return 1;", "return 2;"} {
		if !strings.Contains(out, want) {
			t.Fatalf("switch missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "DS_TARGET") {
		t.Fatalf("indirect dispatch was not folded into a switch:\n%s", out)
	}
}

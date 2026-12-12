package arm64lift

import (
	"strings"
	"testing"

	"github.com/destruct/destruct/internal/ir"
)

func renderCondForTest(cond ir.Expr) string {
	stmts := []ir.Stmt{&ir.IfStmt{
		Cond: cond,
		Then: &ir.Block{Statements: []ir.Stmt{&ir.ExprStmt{Expr: &ir.StaticMethodCall{Method: "hit"}}}},
	}}
	simplified := SimplifyConditions(stmts)
	var b strings.Builder
	RenderCFunctionWithOptions(&b, "sub_test", simplified, CRenderOptions{})
	return b.String()
}

func TestSimplifyConditions_NegatedComparison(t *testing.T) {
	cond := &ir.UnaryExpr{Op: "!", Expr: &ir.BinaryExpr{
		Op:    "<",
		Left:  &ir.LocalVar{Name: "x"},
		Right: &ir.IntLit{Value: 2},
	}}
	out := renderCondForTest(cond)
	if !strings.Contains(out, "if (x >= 2) {") {
		t.Fatalf("expected a direct >= compare, got:\n%s", out)
	}
}

func TestSimplifyConditions_OrOfRangeTests(t *testing.T) {
	cond := &ir.BinaryExpr{
		Op: "||",
		Left: &ir.BinaryExpr{
			Op:    ">",
			Left:  &ir.LocalVar{Name: "x"},
			Right: &ir.IntLit{Value: 2},
		},
		Right: &ir.UnaryExpr{Op: "!", Expr: &ir.BinaryExpr{
			Op:    "<",
			Left:  &ir.LocalVar{Name: "x"},
			Right: &ir.IntLit{Value: 2},
		}},
	}
	out := renderCondForTest(cond)
	if !strings.Contains(out, "if (x >= 2) {") {
		t.Fatalf("expected the || range test to collapse, got:\n%s", out)
	}
}

func TestSimplifyConditions_ConstantTernaryAndMask(t *testing.T) {
	cond := &ir.BinaryExpr{
		Op: "==",
		Left: &ir.BinaryExpr{
			Op: "&",
			Left: &ir.BinaryExpr{
				Op:    "-",
				Left:  &ir.IntLit{Value: 0},
				Right: &ir.IntLit{Value: 1},
			},
			Right: &ir.IntLit{Value: 0},
		},
		Right: &ir.IntLit{Value: 0},
	}
	out := renderCondForTest(cond)
	if !strings.Contains(out, "if (1) {") {
		t.Fatalf("expected constant folding to prove the condition true, got:\n%s", out)
	}
}

func TestSimplifyConditions_Truthiness(t *testing.T) {
	cond := &ir.BinaryExpr{
		Op:    "!=",
		Left:  &ir.LocalVar{Name: "flag"},
		Right: &ir.IntLit{Value: 0},
	}
	out := renderCondForTest(cond)
	if !strings.Contains(out, "if (flag) {") {
		t.Fatalf("expected a truthiness test, got:\n%s", out)
	}
	cond = &ir.BinaryExpr{
		Op:    "==",
		Left:  &ir.LocalVar{Name: "flag"},
		Right: &ir.IntLit{Value: 0},
	}
	out = renderCondForTest(cond)
	if !strings.Contains(out, "if (!flag) {") {
		t.Fatalf("expected a negated truthiness test, got:\n%s", out)
	}
}

func TestSimplifyConditions_DropsRedundantAndOne(t *testing.T) {
	// (!(a != b) || (a + 4) == b) & 1
	inner := &ir.BinaryExpr{
		Op: "||",
		Left: &ir.UnaryExpr{Op: "!", Expr: &ir.BinaryExpr{
			Op:    "!=",
			Left:  &ir.LocalVar{Name: "a"},
			Right: &ir.LocalVar{Name: "b"},
		}},
		Right: &ir.BinaryExpr{
			Op:    "==",
			Left:  &ir.BinaryExpr{Op: "+", Left: &ir.LocalVar{Name: "a"}, Right: &ir.IntLit{Value: 4}},
			Right: &ir.LocalVar{Name: "b"},
		},
	}
	cond := &ir.BinaryExpr{Op: "&", Left: inner, Right: &ir.IntLit{Value: 1}}
	out := renderCondForTest(cond)
	if strings.Contains(out, "& 1") || !strings.Contains(out, "a == b") || !strings.Contains(out, "(a + 4) == b") {
		t.Fatalf("expected the &1 wrapper to disappear and !(a != b) to flip, got:\n%s", out)
	}
}

func TestSimplifyConditions_XorAsInequality(t *testing.T) {
	cond := &ir.BinaryExpr{
		Op:    "^",
		Left:  &ir.LocalVar{Name: "a"},
		Right: &ir.LocalVar{Name: "b"},
	}
	out := renderCondForTest(cond)
	if !strings.Contains(out, "if (a != b) {") {
		t.Fatalf("expected xor to render as inequality, got:\n%s", out)
	}
}

func TestSimplifyConditions_NotOfAndOne(t *testing.T) {
	inner := &ir.BinaryExpr{
		Op: "||",
		Left: &ir.UnaryExpr{Op: "!", Expr: &ir.BinaryExpr{
			Op: "!=", Left: &ir.LocalVar{Name: "x0"}, Right: &ir.LocalVar{Name: "x1"},
		}},
		Right: &ir.BinaryExpr{
			Op:    "==",
			Left:  &ir.BinaryExpr{Op: "+", Left: &ir.LocalVar{Name: "x0"}, Right: &ir.IntLit{Value: 4}},
			Right: &ir.LocalVar{Name: "x1"},
		},
	}
	cond := &ir.UnaryExpr{Op: "!", Expr: &ir.BinaryExpr{Op: "&", Left: inner, Right: &ir.IntLit{Value: 1}}}
	out := renderCondForTest(cond)
	t.Logf("%s", out)
	if strings.Contains(out, "& 1") {
		t.Fatalf("expected !((...) & 1) to simplify, got:\n%s", out)
	}
}

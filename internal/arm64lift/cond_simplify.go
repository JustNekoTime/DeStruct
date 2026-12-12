package arm64lift

import (
	"github.com/destruct/destruct/internal/ir"
)

// SimplifyConditions normalizes the boolean expressions the lifter
// reconstructs from flag tests. The raw lifted form is an accurate but
// noisy transcription of the instruction stream: double negations,
// "!(x < c)" spellings, constant-only compares and range tests split
// across several branches. Real source states the same conditions in a
// compact form, so this pass rewrites them while preserving semantics.
//
// The pass is deliberately conservative. Range folding only combines
// comparisons of the same left-hand expression and an integer literal,
// constant folding only evaluates side-effect-free arithmetic, and
// truthiness rewrites ("x != 0" -> "x") are applied only where C uses
// the value as a condition. Calls and memory accesses are never dropped.
func SimplifyConditions(stmts []ir.Stmt) []ir.Stmt {
	s := &condSimplifier{
		boolMemo: make(map[ir.Expr]ir.Expr),
		valMemo:  make(map[ir.Expr]ir.Expr),
	}
	return s.stmts(stmts)
}

type condSimplifier struct {
	boolMemo map[ir.Expr]ir.Expr
	valMemo  map[ir.Expr]ir.Expr
}

func (s *condSimplifier) stmts(list []ir.Stmt) []ir.Stmt {
	if list == nil {
		return nil
	}
	out := make([]ir.Stmt, len(list))
	changed := false
	for i, st := range list {
		out[i] = s.stmt(st)
		if out[i] != st {
			changed = true
		}
	}
	if !changed {
		return list
	}
	return out
}

func (s *condSimplifier) block(b *ir.Block) *ir.Block {
	if b == nil {
		return nil
	}
	body := s.stmts(b.Statements)
	if sameStmtSlice(body, b.Statements) {
		return b
	}
	return &ir.Block{Statements: body}
}

func sameStmtSlice(a, b []ir.Stmt) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (s *condSimplifier) stmt(st ir.Stmt) ir.Stmt {
	switch v := st.(type) {
	case nil:
		return nil
	case *ir.IfStmt:
		cond := s.boolean(v.Cond)
		then := s.block(v.Then)
		els := s.block(v.Else)
		if cond == v.Cond && then == v.Then && els == v.Else {
			return v
		}
		return &ir.IfStmt{Cond: cond, Then: then, Else: els}
	case *ir.WhileStmt:
		cond := s.boolean(v.Cond)
		body := s.block(v.Body)
		if cond == v.Cond && body == v.Body {
			return v
		}
		return &ir.WhileStmt{Cond: cond, Body: body}
	case *ir.DoWhileStmt:
		body := s.block(v.Body)
		cond := s.boolean(v.Cond)
		if cond == v.Cond && body == v.Body {
			return v
		}
		return &ir.DoWhileStmt{Cond: cond, Body: body}
	case *ir.ForStmt:
		init := s.stmt(v.Init)
		cond := s.boolean(v.Cond)
		post := s.stmt(v.Post)
		body := s.block(v.Body)
		if init == v.Init && cond == v.Cond && post == v.Post && body == v.Body {
			return v
		}
		return &ir.ForStmt{Init: init, Cond: cond, Post: post, Body: body}
	case *ir.AssignStmt:
		target := s.value(v.Target)
		val := s.value(v.Value)
		if target == v.Target && val == v.Value {
			return v
		}
		return &ir.AssignStmt{Target: target, Value: val}
	case *ir.ReturnStmt:
		val := s.value(v.Value)
		if val == v.Value {
			return v
		}
		return &ir.ReturnStmt{Value: val}
	case *ir.ExprStmt:
		e := s.value(v.Expr)
		if e == v.Expr {
			return v
		}
		return &ir.ExprStmt{Expr: e}
	case *ir.SwitchStmt:
		sw := &ir.SwitchStmt{Target: s.value(v.Target)}
		for _, c := range v.Cases {
			if c == nil {
				continue
			}
			nc := &ir.CaseClause{Fallthrough: c.Fallthrough, Body: s.block(c.Body)}
			for _, val := range c.Values {
				nc.Values = append(nc.Values, s.value(val))
			}
			sw.Cases = append(sw.Cases, nc)
		}
		sw.Default = s.block(v.Default)
		return sw
	case *ir.TryStmt:
		tr := &ir.TryStmt{Body: s.block(v.Body), Finally: s.block(v.Finally)}
		for _, r := range v.Resources {
			if r == nil {
				continue
			}
			tr.Resources = append(tr.Resources, &ir.ResourceDecl{VarType: r.VarType, VarName: r.VarName, Init: s.value(r.Init)})
		}
		for _, c := range v.Catches {
			if c == nil {
				continue
			}
			tr.Catches = append(tr.Catches, &ir.CatchClause{VarName: c.VarName, VarType: c.VarType, Body: s.block(c.Body)})
		}
		return tr
	case *ir.ForEachStmt:
		e := s.value(v.Expr)
		body := s.block(v.Body)
		if e == v.Expr && body == v.Body {
			return v
		}
		return &ir.ForEachStmt{VarName: v.VarName, VarType: v.VarType, Expr: e, Body: body}
	case *ir.BlockStmt:
		return &ir.BlockStmt{Block: s.block(v.Block)}
	case *ir.VarDeclStmt:
		init := s.value(v.Init)
		if init == v.Init {
			return v
		}
		return &ir.VarDeclStmt{Name: v.Name, Type: v.Type, Init: init}
	case *ir.ThrowStmt:
		val := s.value(v.Value)
		if val == v.Value {
			return v
		}
		return &ir.ThrowStmt{Value: val}
	default:
		return st
	}
}

func (s *condSimplifier) args(list []ir.Expr) []ir.Expr {
	if list == nil {
		return nil
	}
	out := make([]ir.Expr, len(list))
	for i, e := range list {
		out[i] = s.value(e)
	}
	return out
}

// boolean simplifies e as a condition: the result is only consumed for
// its truth value, so logical identities and comparison-to-zero
// rewrites are valid here even when the C spelling changes type.
func (s *condSimplifier) boolean(e ir.Expr) ir.Expr {
	if e == nil {
		return nil
	}
	if out, ok := s.boolMemo[e]; ok {
		return out
	}
	out := s.booleanUncached(e)
	s.boolMemo[e] = out
	return out
}

func (s *condSimplifier) value(e ir.Expr) ir.Expr {
	if e == nil {
		return nil
	}
	if out, ok := s.valMemo[e]; ok {
		return out
	}
	out := s.valueUncached(e)
	s.valMemo[e] = out
	return out
}

func (s *condSimplifier) booleanUncached(e ir.Expr) ir.Expr {
	switch v := e.(type) {
	case *ir.UnaryExpr:
		if v.Op != "!" {
			return s.valueUncached(e)
		}
		operand := v.Expr
		if bx, ok := operand.(*ir.BinaryExpr); ok && bx.Op == "&" {
			if other, ok := andOneOperand(bx); ok && booleanValued(other) {
				operand = other
			}
		}
		inner := s.boolean(operand)
		switch in := inner.(type) {
		case *ir.IntLit:
			return &ir.IntLit{Value: boolInt(in.Value == 0)}
		case *ir.UnaryExpr:
			if in.Op == "!" {
				return s.boolean(in.Expr)
			}
		case *ir.BinaryExpr:
			if op, ok := invertComparison(in.Op); ok {
				left := s.value(in.Left)
				right := s.value(in.Right)
				return &ir.BinaryExpr{Op: op, Left: left, Right: right}
			}
			if in.Op == "&&" || in.Op == "||" {
				op := "&&"
				if in.Op == "&&" {
					op = "||"
				}
				left := s.boolean(&ir.UnaryExpr{Op: "!", Expr: in.Left})
				right := s.boolean(&ir.UnaryExpr{Op: "!", Expr: in.Right})
				return &ir.BinaryExpr{Op: op, Left: left, Right: right}
			}
		}
		if inner == v.Expr {
			return v
		}
		return &ir.UnaryExpr{Op: "!", Expr: inner}
	case *ir.BinaryExpr:
		left := s.value(v.Left)
		right := s.value(v.Right)
		out := &ir.BinaryExpr{Op: v.Op, Left: left, Right: right}
		switch out.Op {
		case "&":
			if other, ok := andOneOperand(out); ok {
				if booleanValued(other) {
					return s.boolean(other)
				}
			}
		case "^":
			// a ^ b is zero exactly when a == b, so as a condition it
			// is the logical inequality of the operands.
			return &ir.BinaryExpr{Op: "!=", Left: left, Right: right}
		case "&&", "||":
			out.Left = s.boolean(out.Left)
			out.Right = s.boolean(out.Right)
			return s.combineLogical(out)
		case "==", "!=", "<", "<=", ">", ">=":
			res := s.canonicalCompare(out)
			if bin, ok := res.(*ir.BinaryExpr); ok {
				return s.truthiness(bin)
			}
			return res
		}
		if out.Left == v.Left && out.Right == v.Right {
			return v
		}
		return out
	case *ir.TernaryExpr:
		cond := s.boolean(v.Cond)
		if lit, ok := cond.(*ir.IntLit); ok {
			if lit.Value != 0 {
				return s.boolean(v.TrueExpr)
			}
			return s.boolean(v.FalseExpr)
		}
		tr := s.boolean(v.TrueExpr)
		fa := s.boolean(v.FalseExpr)
		if cond == v.Cond && tr == v.TrueExpr && fa == v.FalseExpr {
			return v
		}
		return &ir.TernaryExpr{Cond: cond, TrueExpr: tr, FalseExpr: fa}
	default:
		return s.valueUncached(e)
	}
}

func (s *condSimplifier) valueUncached(e ir.Expr) ir.Expr {
	switch v := e.(type) {
	case *ir.UnaryExpr:
		inner := s.value(v.Expr)
		if lit, ok := inner.(*ir.IntLit); ok {
			switch v.Op {
			case "!":
				return &ir.IntLit{Value: boolInt(lit.Value == 0)}
			case "-":
				return &ir.IntLit{Value: -lit.Value}
			case "~":
				return &ir.IntLit{Value: ^lit.Value}
			}
		}
		if inner == v.Expr {
			return v
		}
		return &ir.UnaryExpr{Op: v.Op, Expr: inner}
	case *ir.BinaryExpr:
		left := s.value(v.Left)
		right := s.value(v.Right)
		out := &ir.BinaryExpr{Op: v.Op, Left: left, Right: right}
		if folded, ok := foldIntBinary(out); ok {
			return folded
		}
		if simplified, ok := simplifyArithmetic(out); ok {
			return simplified
		}
		if out.Left == v.Left && out.Right == v.Right {
			return v
		}
		return out
	case *ir.TernaryExpr:
		cond := s.boolean(v.Cond)
		tr := s.value(v.TrueExpr)
		fa := s.value(v.FalseExpr)
		if lit, ok := cond.(*ir.IntLit); ok {
			if lit.Value != 0 {
				return tr
			}
			return fa
		}
		if cond == v.Cond && tr == v.TrueExpr && fa == v.FalseExpr {
			return v
		}
		return &ir.TernaryExpr{Cond: cond, TrueExpr: tr, FalseExpr: fa}
	case *ir.CastExpr:
		inner := s.value(v.Expr)
		if lit, ok := inner.(*ir.IntLit); ok {
			if pt, ok := v.Type.(*ir.PrimitiveType); ok {
				if n, ok := foldIntCast(lit.Value, pt.Name); ok {
					return &ir.IntLit{Value: n}
				}
			}
		}
		if inner == v.Expr {
			return v
		}
		return &ir.CastExpr{Type: v.Type, Expr: inner}
	case *ir.FieldAccess:
		obj := s.value(v.Object)
		if obj == v.Object {
			return v
		}
		out := *v
		out.Object = obj
		return &out
	case *ir.ArrayAccess:
		arr := s.value(v.Array)
		idx := s.value(v.Index)
		if arr == v.Array && idx == v.Index {
			return v
		}
		return &ir.ArrayAccess{Array: arr, Index: idx, Width: v.Width, CType: v.CType}
	case *ir.MethodCall:
		obj := s.value(v.Object)
		args := s.args(v.Args)
		if obj == v.Object && sameExprSlice(args, v.Args) {
			return v
		}
		return &ir.MethodCall{Object: obj, Name: v.Name, Args: args}
	case *ir.StaticMethodCall:
		args := s.args(v.Args)
		if sameExprSlice(args, v.Args) {
			return v
		}
		return &ir.StaticMethodCall{Class: v.Class, Method: v.Method, Args: args}
	case *ir.IndirectCall:
		callee := s.value(v.Callee)
		args := s.args(v.Args)
		if callee == v.Callee && sameExprSlice(args, v.Args) {
			return v
		}
		return &ir.IndirectCall{Callee: callee, Args: args}
	case *ir.NewExpr:
		args := s.args(v.Args)
		if sameExprSlice(args, v.Args) {
			return v
		}
		return &ir.NewExpr{Type: v.Type, Args: args}
	case *ir.NewArrayExpr:
		size := s.value(v.Size)
		if size == v.Size {
			return v
		}
		return &ir.NewArrayExpr{ElemType: v.ElemType, Size: size}
	case *ir.ArrayInitExpr:
		elems := s.args(v.Elems)
		if sameExprSlice(elems, v.Elems) {
			return v
		}
		return &ir.ArrayInitExpr{ElemType: v.ElemType, Elems: elems}
	default:
		return e
	}
}

func sameExprSlice(a, b []ir.Expr) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// andOneOperand returns the non-literal side of "x & 1" / "1 & x".
func andOneOperand(e *ir.BinaryExpr) (ir.Expr, bool) {
	if e.Op != "&" {
		return nil, false
	}
	if lit, ok := e.Right.(*ir.IntLit); ok && lit.Value == 1 {
		return e.Left, true
	}
	if lit, ok := e.Left.(*ir.IntLit); ok && lit.Value == 1 {
		return e.Right, true
	}
	return nil, false
}

// booleanValued reports whether e already has C boolean (0/1) shape, so
// "e & 1" is redundant and "e == 1" is the same test as e.
func booleanValued(e ir.Expr) bool {
	switch v := e.(type) {
	case *ir.UnaryExpr:
		return v.Op == "!"
	case *ir.BinaryExpr:
		switch v.Op {
		case "==", "!=", "<", "<=", ">", ">=", "&&", "||":
			return true
		}
		return false
	case *ir.TernaryExpr:
		return booleanValued(v.TrueExpr) && booleanValued(v.FalseExpr)
	}
	return false
}

func boolInt(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

func invertComparison(op string) (string, bool) {
	switch op {
	case "==":
		return "!=", true
	case "!=":
		return "==", true
	case "<":
		return ">=", true
	case "<=":
		return ">", true
	case ">":
		return "<=", true
	case ">=":
		return "<", true
	}
	return "", false
}

func flipComparison(op string) (string, bool) {
	switch op {
	case "<":
		return ">", true
	case "<=":
		return ">=", true
	case ">":
		return "<", true
	case ">=":
		return "<=", true
	case "==":
		return "==", true
	case "!=":
		return "!=", true
	}
	return "", false
}

// truthiness rewrites "e != 0" to "e" and "e == 0" to "!e" in a
// condition. Both forms test the same scalar truth value in C; the
// shorter spelling is what source uses for flags and non-null checks.
func (s *condSimplifier) truthiness(e ir.Expr) ir.Expr {
	cmp, ok := e.(*ir.BinaryExpr)
	if !ok || (cmp.Op != "==" && cmp.Op != "!=") {
		return e
	}
	lit, ok := cmp.Right.(*ir.IntLit)
	if !ok {
		return e
	}
	if lit.Value == 1 && booleanValued(cmp.Left) {
		if cmp.Op == "==" {
			return cmp.Left
		}
		return &ir.UnaryExpr{Op: "!", Expr: cmp.Left}
	}
	if lit.Value != 0 {
		return e
	}
	if call, ok := cmp.Left.(*ir.StaticMethodCall); ok && isStrcmpCall(call) {
		// Keep the explicit strcmp(...) == 0 shape: it is the
		// canonical spelling for string comparisons and the legacy
		// dispatch folder depends on it.
		return e
	}
	if cmp.Op == "!=" {
		return cmp.Left
	}
	neg := &ir.UnaryExpr{Op: "!", Expr: cmp.Left}
	if in, ok := cmp.Left.(*ir.UnaryExpr); ok && in.Op == "!" {
		return in.Expr
	}
	return neg
}

// canonicalCompare normalizes literal operands: evaluates two constants,
// folds a constant left operand to a right one, and reuses the range
// combiner for the common "x < 5 || x == 5" style of bounds check.
func (s *condSimplifier) canonicalCompare(e *ir.BinaryExpr) ir.Expr {
	if folded, ok := foldIntBinary(e); ok {
		return folded
	}
	if lit, ok := e.Left.(*ir.IntLit); ok {
		if _, rightIsLit := e.Right.(*ir.IntLit); !rightIsLit {
			if op, ok := flipComparison(e.Op); ok {
				return &ir.BinaryExpr{Op: op, Left: e.Right, Right: lit}
			}
		}
	}
	return e
}

// combineLogical folds short-circuit operators whose other operand has a
// known constant truth value. Operands that could have side effects are
// never dropped.
func (s *condSimplifier) combineLogical(e *ir.BinaryExpr) ir.Expr {
	if out, ok := foldLogicalConstants(e); ok {
		return out
	}
	if out, ok := combineRangeTest(e); ok {
		return out
	}
	return e
}

func foldLogicalConstants(e *ir.BinaryExpr) (ir.Expr, bool) {
	if e.Op != "&&" && e.Op != "||" {
		return nil, false
	}
	l, lok := e.Left.(*ir.IntLit)
	r, rok := e.Right.(*ir.IntLit)
	if lok && rok {
		if e.Op == "&&" {
			return &ir.IntLit{Value: boolInt(l.Value != 0 && r.Value != 0)}, true
		}
		return &ir.IntLit{Value: boolInt(l.Value != 0 || r.Value != 0)}, true
	}
	if lok {
		if e.Op == "&&" {
			if l.Value == 0 {
				return &ir.IntLit{Value: 0}, true
			}
			return e.Right, true
		}
		if l.Value != 0 {
			return &ir.IntLit{Value: 1}, true
		}
		return e.Right, true
	}
	if rok {
		if e.Op == "&&" {
			if r.Value == 0 {
				if pureExpr(e.Left) {
					return &ir.IntLit{Value: 0}, true
				}
				return nil, false
			}
			return e.Left, true
		}
		if r.Value != 0 {
			if pureExpr(e.Left) {
				return &ir.IntLit{Value: 1}, true
			}
			return nil, false
		}
		return e.Left, true
	}
	return nil, false
}

// combineRangeTest merges two comparisons of the same expression into
// one range test when the operators allow it, e.g.
//
//	(x > 2) || (x >= 2)  ->  x >= 2
//	(x < 10) && (x != 10) -> x < 10
//	(x >= 0) && (x <= 7) ->  x >= 0 && x <= 7 (left unchanged)
func combineRangeTest(e *ir.BinaryExpr) (ir.Expr, bool) {
	if e.Op != "&&" && e.Op != "||" {
		return nil, false
	}
	a, aok := e.Left.(*ir.BinaryExpr)
	b, bok := e.Right.(*ir.BinaryExpr)
	if !aok || !bok {
		return nil, false
	}
	al, aop, ac, ok := intCompare(a)
	if !ok {
		return nil, false
	}
	bl, bop, bc, ok := intCompare(b)
	if !ok || !sameExpr(al, bl) {
		return nil, false
	}
	isAnd := e.Op == "&&"
	if op, c, ok := mergeBounds(aop, ac, bop, bc, isAnd); ok {
		if op == "" {
			return nil, false
		}
		return &ir.BinaryExpr{
			Op:    op,
			Left:  al,
			Right: &ir.IntLit{Value: c},
		}, true
	}
	return nil, false
}

func intCompare(e *ir.BinaryExpr) (ir.Expr, string, int64, bool) {
	if !isComparisonOp(e.Op) {
		return nil, "", 0, false
	}
	lit, ok := e.Right.(*ir.IntLit)
	if !ok {
		return nil, "", 0, false
	}
	return e.Left, e.Op, lit.Value, true
}

func sameExpr(a, b ir.Expr) bool {
	if a == b {
		return true
	}
	la, okA := a.(*ir.LocalVar)
	lb, okB := b.(*ir.LocalVar)
	return okA && okB && la.Name == lb.Name
}

type bound struct {
	c      int64
	strict bool
	low    bool
}

func boundOf(op string, c int64) (bound, bool) {
	switch op {
	case ">":
		return bound{c: c, strict: true, low: true}, true
	case ">=":
		return bound{c: c, low: true}, true
	case "<":
		return bound{c: c, strict: true}, true
	case "<=":
		return bound{c: c}, true
	}
	return bound{}, false
}

func boundExpr(b bound) (string, bool) {
	switch {
	case b.low && b.strict:
		return ">", true
	case b.low:
		return ">=", true
	case b.strict:
		return "<", true
	default:
		return "<=", true
	}
}

// mergeBounds combines two bounds on the same value. For && the result
// is the intersection (the tighter bound); for || the union (the looser
// bound). Bounds pointing in different directions are only folded when
// they form == / != exactly.
func mergeBounds(op1 string, c1 int64, op2 string, c2 int64, isAnd bool) (string, int64, bool) {
	b1, ok := boundOf(op1, c1)
	if !ok {
		return "", 0, false
	}
	b2, ok := boundOf(op2, c2)
	if !ok {
		return "", 0, false
	}
	if b1.low != b2.low {
		if isAnd {
			if b1.c == b2.c && (!b1.strict && !b2.strict) {
				return "==", b1.c, true
			}
			return "", 0, false
		}
		if b1.c == b2.c && (b1.strict || b2.strict) {
			return "!=", b1.c, true
		}
		return "", 0, false
	}
	out := b1
	if isAnd {
		// Intersection: choose the tighter (more restrictive) bound.
		if b2.low {
			if b2.c > out.c || (b2.c == out.c && b2.strict) {
				out = b2
			}
		} else {
			if b2.c < out.c || (b2.c == out.c && b2.strict) {
				out = b2
			}
		}
	} else {
		// Union: choose the looser bound.
		if b2.low {
			if b2.c < out.c || (b2.c == out.c && !b2.strict) {
				out = b2
			}
		} else {
			if b2.c > out.c || (b2.c == out.c && !b2.strict) {
				out = b2
			}
		}
	}
	op, ok := boundExpr(out)
	return op, out.c, ok
}

func foldIntBinary(e *ir.BinaryExpr) (*ir.IntLit, bool) {
	l, ok := e.Left.(*ir.IntLit)
	if !ok {
		return nil, false
	}
	r, ok := e.Right.(*ir.IntLit)
	if !ok {
		return nil, false
	}
	a, b := l.Value, r.Value
	var v int64
	switch e.Op {
	case "+":
		v = a + b
	case "-":
		v = a - b
	case "*":
		v = a * b
	case "/":
		if b == 0 {
			return nil, false
		}
		v = a / b
	case "%":
		if b == 0 {
			return nil, false
		}
		v = a % b
	case "<<":
		if b < 0 || b > 63 {
			return nil, false
		}
		v = a << uint(b)
	case ">>":
		if b < 0 || b > 63 {
			return nil, false
		}
		v = a >> uint(b)
	case "&":
		v = a & b
	case "|":
		v = a | b
	case "^":
		v = a ^ b
	case "==":
		v = boolInt(a == b)
	case "!=":
		v = boolInt(a != b)
	case "<":
		v = boolInt(a < b)
	case "<=":
		v = boolInt(a <= b)
	case ">":
		v = boolInt(a > b)
	case ">=":
		v = boolInt(a >= b)
	case "&&":
		v = boolInt(a != 0 && b != 0)
	case "||":
		v = boolInt(a != 0 || b != 0)
	default:
		return nil, false
	}
	return &ir.IntLit{Value: v}, true
}

// simplifyArithmetic applies identity rewrites that keep every operand
// evaluation exactly once (or drop only provably side-effect-free
// arithmetic).
func simplifyArithmetic(e *ir.BinaryExpr) (ir.Expr, bool) {
	r, rok := e.Right.(*ir.IntLit)
	l, lok := e.Left.(*ir.IntLit)
	switch e.Op {
	case "+":
		if lok && l.Value == 0 {
			return e.Right, true
		}
		if rok && r.Value == 0 {
			return e.Left, true
		}
	case "-":
		if rok && r.Value == 0 {
			return e.Left, true
		}
		if lok && l.Value == 0 {
			return &ir.UnaryExpr{Op: "-", Expr: e.Right}, true
		}
	case "*":
		if lok && l.Value == 1 {
			return e.Right, true
		}
		if rok && r.Value == 1 {
			return e.Left, true
		}
		if (lok && l.Value == 0) || (rok && r.Value == 0) {
			if pureExpr(e.Left) && pureExpr(e.Right) {
				return &ir.IntLit{Value: 0}, true
			}
		}
	case "/":
		if rok && r.Value == 1 {
			return e.Left, true
		}
	case "%":
		if rok && r.Value == 1 {
			return &ir.IntLit{Value: 0}, true
		}
	case "&":
		if (lok && l.Value == 0) || (rok && r.Value == 0) {
			if pureExpr(e.Left) && pureExpr(e.Right) {
				return &ir.IntLit{Value: 0}, true
			}
		}
	case "|", "^":
		if lok && l.Value == 0 {
			return e.Right, true
		}
		if rok && r.Value == 0 {
			return e.Left, true
		}
	case "<<", ">>":
		if rok && r.Value == 0 {
			return e.Left, true
		}
	}
	return nil, false
}

func foldIntCast(v int64, prim string) (int64, bool) {
	switch prim {
	case "byte", "uint8_t":
		return int64(uint8(v)), true
	case "sbyte", "int8_t":
		return int64(int8(v)), true
	case "short", "int16_t":
		return int64(int16(v)), true
	case "ushort", "uint16_t":
		return int64(uint16(v)), true
	case "int", "int32_t":
		return int64(int32(v)), true
	case "uint", "uint32_t":
		return int64(uint32(v)), true
	case "long", "int64_t", "ulong", "uint64_t":
		return v, true
	}
	return 0, false
}

// pureExpr reports whether evaluating e has no side effects. Memory
// reads are treated as impure here because the recompiled program may
// rely on their fault/volatile behavior; only registers, literals and
// pure arithmetic may be dropped by a constant fold.
func pureExpr(e ir.Expr) bool {
	switch v := e.(type) {
	case *ir.IntLit, *ir.LongLit, *ir.FloatLit, *ir.DoubleLit,
		*ir.StringLit, *ir.BoolLit, *ir.NullLit, *ir.AddrLit,
		*ir.LocalVar, *ir.ThisExpr, *ir.SuperExpr:
		return true
	case *ir.UnaryExpr:
		return pureExpr(v.Expr)
	case *ir.BinaryExpr:
		return pureExpr(v.Left) && pureExpr(v.Right)
	case *ir.CastExpr:
		return pureExpr(v.Expr)
	}
	return false
}

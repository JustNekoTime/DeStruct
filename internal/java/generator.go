package java

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/template"
	"unicode"

	"github.com/destruct/destruct/internal/atomicfile"
	"github.com/destruct/destruct/internal/ir"
)

type Options struct {
	OutputDir string
	Deobf     bool
	Verbose   bool
}

type Generator struct {
	opts Options
	// innerClasses buffers member classes by their enclosing class.
	innerClasses map[classKey][]*ir.Class
}

type classKey struct {
	pkg  string
	name string
}

func NewGenerator(opts Options) *Generator {
	if opts.OutputDir == "" {
		opts.OutputDir = "output"
	}
	return &Generator{opts: opts, innerClasses: make(map[classKey][]*ir.Class)}
}

func (g *Generator) Generate(prog *ir.Program) error {
	if err := os.MkdirAll(g.opts.OutputDir, 0o755); err != nil {
		return fmt.Errorf("creating output dir: %w", err)
	}

	for _, class := range prog.Classes {
		if err := g.generateClass(class); err != nil {
			return fmt.Errorf("generating class %s: %w", class.Name, err)
		}
	}

	return nil
}

// GenerateClass writes a class and its buffered members. Named member classes
// are buffered until their enclosing class is generated. Anonymous and local
// classes (e.g. Outer$1 and Outer$1Local) are written as separate files.
func (g *Generator) GenerateClass(class *ir.Class) error {
	if idx := strings.LastIndexByte(class.Name, '$'); idx > 0 && idx+1 < len(class.Name) {
		first := class.Name[idx+1]
		if first < '0' || first > '9' {
			parent := classKey{class.Package, class.Name[:idx]}
			g.innerClasses[parent] = append(g.innerClasses[parent], class)
			return nil
		}
	}
	return g.generateClass(class)
}

// FlushNestedClasses writes members whose enclosing class was unavailable as
// separate files using their binary names.
func (g *Generator) FlushNestedClasses(ctx context.Context) error {
	parents := make([]classKey, 0, len(g.innerClasses))
	for parent := range g.innerClasses {
		parents = append(parents, parent)
	}
	sort.Slice(parents, func(i, j int) bool {
		if parents[i].pkg != parents[j].pkg {
			return parents[i].pkg < parents[j].pkg
		}
		return parents[i].name < parents[j].name
	})

	// A parent name sorts before its descendants, which may be rendered
	// along with it and removed from the buffer.
	for _, parent := range parents {
		for _, class := range g.innerClasses[parent] {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := g.generateClass(class); err != nil {
				return fmt.Errorf("generating class %s: %w", class.Name, err)
			}
			g.innerClasses[parent] = g.innerClasses[parent][1:]
		}
		delete(g.innerClasses, parent)
	}
	return ctx.Err()
}

func (g *Generator) discardWrittenMembers(parent classKey) {
	for _, member := range g.innerClasses[parent] {
		g.discardWrittenMembers(classKey{member.Package, member.Name})
	}
	delete(g.innerClasses, parent)
}

func (g *Generator) generateClass(class *ir.Class) error {
	pkgDir := strings.ReplaceAll(class.Package, ".", string(os.PathSeparator))
	dir := filepath.Join(g.opts.OutputDir, pkgDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}

	filename := filepath.Join(dir, class.Name+".java")

	imports := collectImports(class)

	tmpl, err := template.New("class").Funcs(template.FuncMap{
		"acc":              accessStr,
		"fmod":             fieldModStr,
		"mmod":             methodModStr,
		"renderAnnotation": renderAnnotation,
		"typeName": func(t ir.Type) string {
			if t == nil {
				return "void"
			}
			return typeName(t)
		},
		"jtype": classNameToJava,
		"params": func(params []*ir.Param) string {
			return renderParams(params)
		},
		"typeParams": func(params []*ir.TypeParam) string {
			if len(params) == 0 {
				return ""
			}
			var parts []string
			for _, tp := range params {
				s := tp.Name
				if len(tp.Bounds) > 0 {
					boundStrs := make([]string, len(tp.Bounds))
					for i, b := range tp.Bounds {
						boundStrs[i] = typeName(b)
					}
					s += " extends " + strings.Join(boundStrs, " & ")
				}
				parts = append(parts, s)
			}
			return "<" + strings.Join(parts, ", ") + ">"
		},
		"classKind": func(f ir.AccessFlags) string {
			if f.IsInterface() {
				return "interface"
			}
			if f.IsEnum() {
				return "enum"
			}
			return "class"
		},
		"isReturnVoid": func(s ir.Stmt) bool {
			if r, ok := s.(*ir.ReturnStmt); ok {
				return r.Value == nil
			}
			return false
		},
		// ctorCall renders a constructor's own leading super(...)/
		// this(...) call - decompileInvoke (internal/jvm/decoder.go)
		// always makes this the first statement of a constructor's own
		// Body, since every real constructor's bytecode begins with
		// exactly one of these (javac inserts an implicit no-arg
		// super() when the source doesn't write either explicitly).
		// Falls back to a bare "super();" only as a defensive default
		// for a Body that doesn't start with one (shouldn't happen for
		// a genuine constructor, but safer than a panic on unexpected
		// input).
		"ctorCall": func(m *ir.Method) string {
			if m.Body != nil && len(m.Body.Statements) > 0 {
				switch m.Body.Statements[0].(type) {
				case *ir.SuperCallStmt, *ir.ThisCallStmt:
					return fmt.Sprint(m.Body.Statements[0])
				}
			}
			return "super();"
		},
		// ctorBodyStatements returns a constructor's own body
		// statements MINUS the leading super(...)/this(...) call
		// ctorCall above already renders - avoids rendering it twice.
		"ctorBodyStatements": func(m *ir.Method) []ir.Stmt {
			if m.Body == nil {
				return nil
			}
			stmts := m.Body.Statements
			if len(stmts) > 0 {
				switch stmts[0].(type) {
				case *ir.SuperCallStmt, *ir.ThisCallStmt:
					return stmts[1:]
				}
			}
			return stmts
		},
		// renderStmt renders a statement at an explicit indentation
		// depth. Constructors and static initializers call it as
		// {{renderStmt . 2}} so nested control flow (if/for/while/...)
		// is emitted with full bodies rather than the abbreviated
		// "if (...) { ... }" form of ir.Stmt.String.
		"renderStmt": func(s ir.Stmt, depth int) string {
			return renderStmt(s, depth)
		},
		"hasSuper": func(s string) bool {
			return s != ""
		},
		"nonEmpty": func(s string) bool {
			return s != ""
		},
		"renderNestedClass": func(c *ir.Class) string {
			return renderNestedClass(c, g, 1)
		},
	}).Parse(javaTemplate)
	if err != nil {
		return err
	}

	type classData struct {
		*ir.Class
		Imports       []string
		NestedClasses []*ir.Class
	}
	key := classKey{class.Package, class.Name}
	data := &classData{
		Class:         class,
		Imports:       imports,
		NestedClasses: g.innerClasses[key],
	}

	f, err := atomicfile.Create(filename, 0o644)
	if err != nil {
		return err
	}
	defer f.Abort()

	if err := tmpl.Execute(f, data); err != nil {
		return err
	}
	if err := f.Commit(); err != nil {
		return err
	}
	g.discardWrittenMembers(key)
	return nil
}

func accessStr(f ir.AccessFlags) string {
	if f.IsPublic() {
		return "public "
	}
	if f.IsPrivate() {
		return "private "
	}
	if f.IsProtected() {
		return "protected "
	}
	return ""
}

func fieldModStr(f ir.AccessFlags) string {
	var mods []string
	if f.IsStatic() {
		mods = append(mods, "static")
	}
	if f.IsFinal() {
		mods = append(mods, "final")
	}
	if f.IsVolatile() {
		mods = append(mods, "volatile")
	}
	if f.IsTransient() {
		mods = append(mods, "transient")
	}
	s := strings.Join(mods, " ")
	if s != "" {
		return s + " "
	}
	return ""
}

func methodModStr(f ir.AccessFlags) string {
	var mods []string
	if f.IsStatic() {
		mods = append(mods, "static")
	}
	if f.IsFinal() {
		mods = append(mods, "final")
	}
	if f.IsAbstract() {
		mods = append(mods, "abstract")
	}
	if f.IsNative() {
		mods = append(mods, "native")
	}
	if f.IsSynchronized() {
		mods = append(mods, "synchronized")
	}
	s := strings.Join(mods, " ")
	if s != "" {
		return s + " "
	}
	return ""
}

func negateCondExpr(e ir.Expr) ir.Expr {
	switch v := e.(type) {
	case *ir.UnaryExpr:
		if v.Op == "!" {
			return v.Expr
		}
		return &ir.UnaryExpr{Op: "!", Expr: e}
	case *ir.BinaryExpr:
		switch v.Op {
		case "==":
			return &ir.BinaryExpr{Op: "!=", Left: v.Left, Right: v.Right}
		case "!=":
			return &ir.BinaryExpr{Op: "==", Left: v.Left, Right: v.Right}
		case "<":
			return &ir.BinaryExpr{Op: ">=", Left: v.Left, Right: v.Right}
		case ">":
			return &ir.BinaryExpr{Op: "<=", Left: v.Left, Right: v.Right}
		case "<=":
			return &ir.BinaryExpr{Op: ">", Left: v.Left, Right: v.Right}
		case ">=":
			return &ir.BinaryExpr{Op: "<", Left: v.Left, Right: v.Right}
		}
	}
	return &ir.UnaryExpr{Op: "!", Expr: e}
}

func renderStmt(s ir.Stmt, depth int) string {
	indent := strings.Repeat("\t", depth)

	switch v := s.(type) {
	case *ir.VarDeclStmt:
		if v.Init != nil {
			return indent + fmt.Sprintf("%s %s = %s;", typeName(v.Type), v.Name, fmt.Sprint(v.Init))
		}
		return indent + fmt.Sprintf("%s %s;", typeName(v.Type), v.Name)
	case *ir.IfStmt:
		thenEmpty := len(v.Then.Statements) == 0
		elseHasContent := v.Else != nil && len(v.Else.Statements) > 0

		if thenEmpty && elseHasContent {
			negCond := negateCondExpr(v.Cond)
			result := indent + "if (" + fmt.Sprint(negCond) + ") {\n"
			for _, stmt := range v.Else.Statements {
				result += renderStmt(stmt, depth+1) + "\n"
			}
			result += indent + "}"
			return result
		}

		result := indent + "if (" + fmt.Sprint(v.Cond) + ") {\n"
		for _, stmt := range v.Then.Statements {
			result += renderStmt(stmt, depth+1) + "\n"
		}
		result += indent + "}"
		if v.Else != nil && len(v.Else.Statements) > 0 {
			result += " else {\n"
			for _, stmt := range v.Else.Statements {
				result += renderStmt(stmt, depth+1) + "\n"
			}
			result += indent + "}"
		}
		return result
	case *ir.WhileStmt:
		result := indent + "while (" + fmt.Sprint(v.Cond) + ") {\n"
		for _, stmt := range v.Body.Statements {
			result += renderStmt(stmt, depth+1) + "\n"
		}
		result += indent + "}"
		return result
	case *ir.DoWhileStmt:
		result := indent + "do {\n"
		for _, stmt := range v.Body.Statements {
			result += renderStmt(stmt, depth+1) + "\n"
		}
		result += indent + "} while (" + fmt.Sprint(v.Cond) + ");"
		return result
	case *ir.ForStmt:
		// renderStmt emits the init/post statements with their own
		// statement terminator, so the init clause already carries the
		// first ';' when present. Java still requires both separators
		// when a clause is empty, hence the explicit ";" fallback.
		init := ""
		if v.Init != nil {
			init = strings.TrimSpace(renderStmt(v.Init, 0))
		}
		post := ""
		if v.Post != nil {
			// The update clause is an expression, not a statement:
			// renderStmt's trailing ';' would produce "for (...; i++;)".
			post = strings.TrimSuffix(strings.TrimSpace(renderStmt(v.Post, 0)), ";")
		}
		cond := ""
		if v.Cond != nil {
			cond = fmt.Sprint(v.Cond)
		}
		header := init
		if header == "" {
			header = ";"
		}
		header += " " + cond + ";"
		if post != "" {
			header += " " + post
		}
		result := indent + "for (" + header + ") {\n"
		if v.Body != nil {
			for _, stmt := range v.Body.Statements {
				result += renderStmt(stmt, depth+1) + "\n"
			}
		}
		result += indent + "}"
		return result
	case *ir.ForEachStmt:
		result := indent + "for (" + typeName(v.VarType) + " " + v.VarName + " : " + fmt.Sprint(v.Expr) + ") {\n"
		for _, stmt := range v.Body.Statements {
			result += renderStmt(stmt, depth+1) + "\n"
		}
		result += indent + "}"
		return result
	case *ir.SwitchStmt:
		result := indent + "switch (" + fmt.Sprint(v.Target) + ") {\n"
		for _, c := range v.Cases {
			for _, val := range c.Values {
				result += indent + "\tcase " + fmt.Sprint(val) + ":\n"
			}
			if c.Body != nil {
				for _, stmt := range c.Body.Statements {
					result += renderStmt(stmt, depth+2) + "\n"
				}
			}
			if !c.Fallthrough && !bodyEndsWithTerminator(c.Body) {
				result += indent + "\t\tbreak;\n"
			}
		}
		if v.Default != nil && len(v.Default.Statements) > 0 {
			result += indent + "\tdefault:\n"
			for _, stmt := range v.Default.Statements {
				result += renderStmt(stmt, depth+2) + "\n"
			}
			if !bodyEndsWithTerminator(v.Default) {
				result += indent + "\t\tbreak;\n"
			}
		}
		result += indent + "}"
		return result
	case *ir.BlockStmt:
		result := indent + "{\n"
		for _, stmt := range v.Block.Statements {
			result += renderStmt(stmt, depth+1) + "\n"
		}
		result += indent + "}"
		return result
	case *ir.SynchronizedStmt:
		result := indent + "synchronized (" + fmt.Sprint(v.Lock) + ") {\n"
		if v.Body != nil {
			for _, stmt := range v.Body.Statements {
				result += renderStmt(stmt, depth+1) + "\n"
			}
		}
		result += indent + "}"
		return result
	case *ir.TryStmt:
		result := indent + "try "
		if len(v.Resources) > 0 {
			result += "("
			for i, r := range v.Resources {
				if i > 0 {
					result += "; "
				}
				result += typeName(r.VarType) + " " + r.VarName + " = " + fmt.Sprint(r.Init)
			}
			result += ") "
		}
		result += "{\n"
		for _, stmt := range v.Body.Statements {
			result += renderStmt(stmt, depth+1) + "\n"
		}
		result += indent + "}"
		for _, c := range v.Catches {
			result += " catch (" + typeName(c.VarType) + " " + c.VarName + ") {\n"
			for _, stmt := range c.Body.Statements {
				result += renderStmt(stmt, depth+1) + "\n"
			}
			result += indent + "}"
		}
		if v.Finally != nil && len(v.Finally.Statements) > 0 {
			result += " finally {\n"
			for _, stmt := range v.Finally.Statements {
				result += renderStmt(stmt, depth+1) + "\n"
			}
			result += indent + "}"
		}
		return result
	default:
		return indent + fmt.Sprint(s)
	}
}

func bodyEndsWithTerminator(b *ir.Block) bool {
	if b == nil || len(b.Statements) == 0 {
		return false
	}
	switch b.Statements[len(b.Statements)-1].(type) {
	case *ir.ReturnStmt, *ir.ThrowStmt:
		return true
	}
	return false
}

func typeName(t ir.Type) string {
	if t == nil {
		return "void"
	}
	switch v := t.(type) {
	case *ir.PrimitiveType:
		return v.Name
	case *ir.ClassType:
		base := classNameToJava(v.Name)
		if len(v.TypeArgs) == 0 {
			return base
		}
		args := make([]string, len(v.TypeArgs))
		for i, a := range v.TypeArgs {
			args[i] = typeName(a)
		}
		return base + "<" + strings.Join(args, ", ") + ">"
	case *ir.WildcardType:
		if v.Bound == nil {
			return "?"
		}
		if v.Extends {
			return "? extends " + typeName(v.Bound)
		}
		return "? super " + typeName(v.Bound)
	case *ir.TypeVarRef:
		return v.Name
	case *ir.ArrayType:
		return typeName(v.Elem) + "[]"
	default:
		return "Object"
	}
}

func classNameToJava(name string) string {
	switch name {
	case "string", "java.lang.String", "java/lang/String":
		return "String"
	case "object", "java.lang.Object", "java/lang/Object":
		return "Object"
	case "int", "java.lang.Integer", "java/lang/Integer":
		return "int"
	case "long", "java.lang.Long", "java/lang/Long":
		return "long"
	case "float", "java.lang.Float", "java/lang/Float":
		return "float"
	case "double", "java.lang.Double", "java/lang/Double":
		return "double"
	case "bool", "boolean", "java.lang.Boolean", "java/lang/Boolean":
		return "boolean"
	case "char", "java.lang.Character", "java/lang/Character":
		return "char"
	case "byte", "java.lang.Byte", "java/lang/Byte":
		return "byte"
	case "short", "java.lang.Short", "java/lang/Short":
		return "short"
	case "void", "java.lang.Void", "java/lang/Void":
		return "void"
	default:
		name = strings.ReplaceAll(name, "/", ".")
		name = dollarToDot(name)
		return name
	}
}

// dollarToDot converts internal-name '$' nested-class separators to
// '.', matching ordinary Java member-access notation ("Outer$Inner" ->
// "Outer.Inner") - EXCEPT when the segment right after a '$' starts
// with a digit, which is how javac names an anonymous class
// ("Outer$3") or a local class ("Outer$1LocalName"): neither is valid
// after a literal '.' in real Java source (a digit there lexes as the
// start of a number, not an identifier), so that specific '$' is left
// as-is - "$" is itself a legal Java identifier character, so
// "Outer$3" stays exactly that rather than becoming the unparseable
// "Outer.3". Mirrored in internal/jvm/decoder.go's own dollarToDot
// (the two packages don't share a dependency this small utility is
// otherwise worth introducing one for).
func dollarToDot(name string) string {
	var b strings.Builder
	runes := []rune(name)
	for i, r := range runes {
		if r == '$' && i+1 < len(runes) && !unicode.IsDigit(runes[i+1]) {
			b.WriteRune('.')
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

var primitiveTypes = map[string]bool{
	"void": true, "boolean": true, "byte": true, "char": true,
	"short": true, "int": true, "long": true, "float": true, "double": true,
	"Object": true, "String": true, "Float": true, "Integer": true,
	"Boolean": true, "Double": true, "Long": true, "Character": true,
	"Byte": true, "Short": true,
}

func collectImports(class *ir.Class) []string {
	seen := map[string]bool{}
	var imports []string

	addImport := func(typeName string) {
		name := strings.ReplaceAll(typeName, "/", ".")
		name = dollarToDot(name)
		if primitiveTypes[name] {
			return
		}
		if name == "java.lang.Object" || strings.HasPrefix(name, "java.lang.") {
			return
		}
		if strings.HasSuffix(name, "[]") {
			name = name[:len(name)-2]
		}
		if class.Package != "" {
			prefix := class.Package + "."
			if strings.HasPrefix(name, prefix) {
				return
			}
		}
		if seen[name] {
			return
		}
		seen[name] = true
		imports = append(imports, name)
	}

	var walkType func(t ir.Type)
	walkType = func(t ir.Type) {
		switch v := t.(type) {
		case *ir.ClassType:
			addImport(v.Name)
			for _, a := range v.TypeArgs {
				walkType(a)
			}
		case *ir.WildcardType:
			if v.Bound != nil {
				walkType(v.Bound)
			}
		case *ir.ArrayType:
			walkType(v.Elem)
		}
	}

	var walkStmt func(s ir.Stmt)

	walkAnnotations := func(anns []*ir.Annotation) {
		for _, ann := range anns {
			addImport(ann.Type)
		}
	}

	var walkExpr func(e ir.Expr)
	walkExpr = func(e ir.Expr) {
		if e == nil {
			return
		}
		switch v := e.(type) {
		case *ir.NewExpr:
			addImport(v.Type)
		case *ir.NewArrayExpr:
			walkType(v.ElemType)
		case *ir.ArrayInitExpr:
			walkType(v.ElemType)
			for _, elem := range v.Elems {
				walkExpr(elem)
			}
		case *ir.CastExpr:
			walkType(v.Type)
			walkExpr(v.Expr)
		case *ir.ClassType:
			// A ClassType can appear as an expression in an
			// "x instanceof SomeClass" BinaryExpr's right-hand side.
			addImport(v.Name)
			for _, a := range v.TypeArgs {
				walkType(a)
			}
		case *ir.MethodCall:
			walkExpr(v.Object)
			for _, arg := range v.Args {
				walkExpr(arg)
			}
		case *ir.StaticMethodCall:
			addImport(v.Class)
			for _, arg := range v.Args {
				walkExpr(arg)
			}
		case *ir.IndirectCall:
			walkExpr(v.Callee)
			for _, arg := range v.Args {
				walkExpr(arg)
			}
		case *ir.FieldAccess:
			walkExpr(v.Object)
		case *ir.BinaryExpr:
			walkExpr(v.Left)
			walkExpr(v.Right)
		case *ir.UnaryExpr:
			walkExpr(v.Expr)
		case *ir.TernaryExpr:
			walkExpr(v.Cond)
			walkExpr(v.TrueExpr)
			walkExpr(v.FalseExpr)
		case *ir.ArrayAccess:
			walkExpr(v.Array)
			walkExpr(v.Index)
		case *ir.MethodRefExpr:
			addImport(v.ClassName)
		case *ir.LambdaExpr:
			if v.Body != nil {
				for _, stmt := range v.Body.Statements {
					walkStmt(stmt)
				}
			}
		}
	}

	walkStmt = func(s ir.Stmt) {
		if s == nil {
			return
		}
		switch v := s.(type) {
		case *ir.VarDeclStmt:
			walkType(v.Type)
			walkExpr(v.Init)
		case *ir.AssignStmt:
			walkExpr(v.Value)
		case *ir.ReturnStmt:
			walkExpr(v.Value)
		case *ir.IfStmt:
			walkExpr(v.Cond)
			if v.Then != nil {
				for _, stmt := range v.Then.Statements {
					walkStmt(stmt)
				}
			}
			if v.Else != nil {
				for _, stmt := range v.Else.Statements {
					walkStmt(stmt)
				}
			}
		case *ir.WhileStmt:
			walkExpr(v.Cond)
			if v.Body != nil {
				for _, stmt := range v.Body.Statements {
					walkStmt(stmt)
				}
			}
		case *ir.DoWhileStmt:
			walkExpr(v.Cond)
			if v.Body != nil {
				for _, stmt := range v.Body.Statements {
					walkStmt(stmt)
				}
			}
		case *ir.ForEachStmt:
			walkType(v.VarType)
			walkExpr(v.Expr)
			if v.Body != nil {
				for _, stmt := range v.Body.Statements {
					walkStmt(stmt)
				}
			}
		case *ir.ExprStmt:
			walkExpr(v.Expr)
		case *ir.SuperCallStmt:
			for _, arg := range v.Args {
				walkExpr(arg)
			}
		case *ir.ThisCallStmt:
			for _, arg := range v.Args {
				walkExpr(arg)
			}
		case *ir.BlockStmt:
			if v.Block != nil {
				for _, stmt := range v.Block.Statements {
					walkStmt(stmt)
				}
			}
		case *ir.SynchronizedStmt:
			walkExpr(v.Lock)
			if v.Body != nil {
				for _, stmt := range v.Body.Statements {
					walkStmt(stmt)
				}
			}
		case *ir.TryStmt:
			for _, r := range v.Resources {
				walkType(r.VarType)
				if r.Init != nil {
					walkExpr(r.Init)
				}
			}
			if v.Body != nil {
				for _, stmt := range v.Body.Statements {
					walkStmt(stmt)
				}
			}
			for _, c := range v.Catches {
				walkType(c.VarType)
				if c.Body != nil {
					for _, stmt := range c.Body.Statements {
						walkStmt(stmt)
					}
				}
			}
		}
	}

	for _, tp := range class.TypeParams {
		for _, b := range tp.Bounds {
			walkType(b)
		}
	}
	for _, field := range class.Fields {
		walkType(field.Type)
		walkAnnotations(field.Annotations)
	}
	for _, method := range class.Methods {
		walkType(method.ReturnType)
		walkAnnotations(method.Annotations)
		for _, param := range method.Params {
			walkType(param.Type)
			walkAnnotations(param.Annotations)
		}
		if method.Body != nil {
			for _, stmt := range method.Body.Statements {
				walkStmt(stmt)
			}
		}
	}
	walkAnnotations(class.Annotations)

	sort.Strings(imports)
	return imports
}

// renderNestedClass renders an inner class as a nested class declaration
// inside its outer class. The output is indented one level deeper.
// The class name is stripped of the outer class prefix (e.g.
// "ModuleScreens$ESPSettings" becomes "ESPSettings").
func renderNestedClass(class *ir.Class, g *Generator, depth int) string {
	var b strings.Builder

	indent := strings.Repeat("\t", depth)

	// Extract simple name (strip outer class prefix)
	simpleName := class.Name
	if idx := strings.LastIndexByte(simpleName, '$'); idx >= 0 {
		simpleName = simpleName[idx+1:]
	}

	// Access modifiers
	b.WriteString(indent)
	if class.Access.IsPublic() {
		b.WriteString("public ")
	}
	if class.Access.IsPrivate() {
		b.WriteString("private ")
	}
	if class.Access.IsProtected() {
		b.WriteString("protected ")
	}
	if class.Access.IsStatic() {
		b.WriteString("static ")
	}
	if class.Access.IsAbstract() {
		b.WriteString("abstract ")
	}
	// Enums are implicitly final, don't emit "final" for them
	isEnum := class.Access.IsEnum()
	if class.Access.IsFinal() && !isEnum {
		b.WriteString("final ")
	}

	// Class kind
	kind := "class"
	if class.Access.IsInterface() {
		kind = "interface"
	} else if isEnum {
		kind = "enum"
	}
	b.WriteString(kind + " " + simpleName)

	// Type parameters
	if len(class.TypeParams) > 0 {
		b.WriteString("<")
		for i, tp := range class.TypeParams {
			if i > 0 {
				b.WriteString(", ")
			}
			b.WriteString(tp.Name)
			if len(tp.Bounds) > 0 {
				b.WriteString(" extends ")
				for j, bound := range tp.Bounds {
					if j > 0 {
						b.WriteString(" & ")
					}
					b.WriteString(typeName(bound))
				}
			}
		}
		b.WriteString(">")
	}

	// Super class
	if class.SuperClass != "" {
		b.WriteString(" extends " + classNameToJava(class.SuperClass))
	}

	// Interfaces
	if len(class.Interfaces) > 0 {
		if class.Access.IsInterface() {
			b.WriteString(" extends ")
		} else {
			b.WriteString(" implements ")
		}
		for i, iface := range class.Interfaces {
			if i > 0 {
				b.WriteString(", ")
			}
			b.WriteString(classNameToJava(iface))
		}
	}

	b.WriteString(" {\n")

	// Fields
	for _, field := range class.Fields {
		b.WriteString(indent + "\t")
		if field.Access.IsPublic() {
			b.WriteString("public ")
		} else if field.Access.IsPrivate() {
			b.WriteString("private ")
		} else if field.Access.IsProtected() {
			b.WriteString("protected ")
		}
		if field.Access.IsStatic() {
			b.WriteString("static ")
		}
		if field.Access.IsFinal() {
			b.WriteString("final ")
		}
		if field.Access.IsVolatile() {
			b.WriteString("volatile ")
		}
		if field.Access.IsTransient() {
			b.WriteString("transient ")
		}
		b.WriteString(typeName(field.Type) + " " + field.Name + ";\n")
	}

	// Methods
	for _, method := range class.Methods {
		b.WriteString("\n")
		b.WriteString(indent + "\t")
		if method.Access.IsPublic() {
			b.WriteString("public ")
		} else if method.Access.IsPrivate() {
			b.WriteString("private ")
		} else if method.Access.IsProtected() {
			b.WriteString("protected ")
		}
		if method.Access.IsStatic() {
			b.WriteString("static ")
		}
		if method.Access.IsAbstract() {
			b.WriteString("abstract ")
		}
		if method.Access.IsFinal() {
			b.WriteString("final ")
		}

		if method.Name == "<init>" {
			// Constructor
			b.WriteString(simpleName + "(")
			b.WriteString(renderParams(method.Params))
			b.WriteString(") {\n")
			if method.Body != nil {
				// Render constructor body (skip super/this calls handled by template)
				for _, stmt := range method.Body.Statements {
					b.WriteString(renderStmt(stmt, depth+2) + "\n")
				}
			}
			b.WriteString(indent + "\t}\n")
		} else if method.Name == "<clinit>" {
			// Static initializer
			b.WriteString(indent + "\tstatic {\n")
			if method.Body != nil {
				for _, stmt := range method.Body.Statements {
					if !isReturnVoid(stmt) {
						b.WriteString(renderStmt(stmt, depth+2) + "\n")
					}
				}
			}
			b.WriteString(indent + "\t}\n")
		} else if method.Access.IsNative() || method.Access.IsAbstract() {
			b.WriteString(typeName(method.ReturnType) + " " + method.Name + "(")
			b.WriteString(renderParams(method.Params))
			b.WriteString(");\n")
		} else {
			b.WriteString(typeName(method.ReturnType) + " " + method.Name + "(")
			b.WriteString(renderParams(method.Params))
			b.WriteString(") {\n")
			if method.Body != nil {
				for _, stmt := range method.Body.Statements {
					if !isReturnVoid(stmt) {
						b.WriteString(renderStmt(stmt, depth+2) + "\n")
					}
				}
			}
			b.WriteString(indent + "\t}\n")
		}
	}

	// Render nested inner classes of this inner class (recursive)
	for _, nested := range g.innerClasses[classKey{class.Package, class.Name}] {
		b.WriteString("\n")
		b.WriteString(renderNestedClass(nested, g, depth+1))
		b.WriteString("\n")
	}

	b.WriteString(indent + "}\n")
	return b.String()
}

func renderAnnotation(a *ir.Annotation) string {
	if a == nil || a.Type == "" {
		return ""
	}
	var b strings.Builder
	b.WriteString("@")
	b.WriteString(classNameToJava(a.Type))
	if len(a.Elements) > 0 {
		b.WriteString("(")
		for i, e := range a.Elements {
			if i > 0 {
				b.WriteString(", ")
			}
			if e.Name != "" {
				b.WriteString(e.Name)
				b.WriteString(" = ")
			}
			b.WriteString(e.Value)
		}
		b.WriteString(")")
	}
	return b.String()
}

func renderParams(params []*ir.Param) string {
	var parts []string
	for _, p := range params {
		prefix := ""
		for _, ann := range p.Annotations {
			prefix += renderAnnotation(ann) + " "
		}
		parts = append(parts, prefix+typeName(p.Type)+" "+p.Name)
	}
	return strings.Join(parts, ", ")
}

func isReturnVoid(s ir.Stmt) bool {
	if r, ok := s.(*ir.ReturnStmt); ok {
		return r.Value == nil
	}
	return false
}

const javaTemplate = `{{- if .Package}}package {{.Package}};

{{end}}{{- if .Imports}}
{{- range .Imports}}import {{.}};
{{end}}
{{end}}{{- range .Annotations}}{{renderAnnotation .}}
{{end}}{{- if .Access.IsPublic}}public {{end -}}
{{- if .Access.IsAbstract}}abstract {{end -}}
{{- if .Access.IsFinal}}final {{end -}}
{{classKind .Access}} {{.Name}}{{typeParams .TypeParams}}{{- if .SuperClass}} extends {{jtype .SuperClass}}{{end -}}
{{- if .Interfaces}} implements {{range $i, $iface := .Interfaces}}{{if $i}}, {{end}}{{jtype $iface}}{{end}}{{end}} {

{{- range .Fields}}
{{- range .Annotations}}
	{{renderAnnotation .}}
{{- end}}
	{{acc .Access}}{{fmod .Access}}{{typeName .Type}} {{.Name}};
{{- end}}
{{- range .Methods}}
{{- range .Annotations}}
	{{renderAnnotation .}}
{{- end}}
{{- if eq .Name "<init>"}}
	{{acc .Access}}{{$.Name}}({{params .Params}}) {
		{{ctorCall .}}
{{- range ctorBodyStatements .}}{{- if not (isReturnVoid .)}}
{{renderStmt . 2}}{{- end}}{{- end}}
	}
{{- else if eq .Name "<clinit>"}}
	static {
{{- if .Body}}{{range .Body.Statements}}{{- if not (isReturnVoid .)}}
{{renderStmt . 2}}{{- end}}{{- end}}{{- end}}
	}
{{- else if or .Access.IsNative .Access.IsAbstract}}
	{{acc .Access}}{{mmod .Access}}{{typeName .ReturnType}} {{.Name}}({{params .Params}});
{{- else}}
	{{acc .Access}}{{mmod .Access}}{{typeName .ReturnType}} {{.Name}}({{params .Params}}) {
{{- if .Body}}{{range .Body.Statements}}
{{renderStmt . 2}}{{- end}}{{- else}}
		// TODO{{- end}}
	}
{{- end}}
{{- end}}
{{- range .NestedClasses}}

{{renderNestedClass .}}{{- end}}
}
`

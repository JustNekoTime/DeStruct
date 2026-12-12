package arm64lift

import (
	"bytes"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"

	"github.com/destruct/destruct/internal/ir"
)

// renderIfChain writes an if statement, collapsing the "else { if (...) }"
// shape every compiler produces for an if/else-if chain into the flat
// "} else if (...) {" form real source uses - which matters a lot for
// decompiled command dispatchers, where the previous nested-block
// rendering made an N-way string dispatch N levels deep. Recursion here
// is over the Else-only tail, so it is exactly as deep as the chain
// itself, not the enclosing statement nesting.
func renderIfChain(w io.Writer, s *ir.IfStmt, depth int, indent string) {
	fmt.Fprintf(w, "%sif (%s) {\n", indent, s.Cond)
	if s.Then != nil {
		RenderStmts(w, s.Then.Statements, depth+1)
	}
	fmt.Fprintf(w, "%s}", indent)
	if s.Else == nil || len(s.Else.Statements) == 0 {
		fmt.Fprintln(w)
		return
	}
	if inner, ok := s.Else.Statements[0].(*ir.IfStmt); ok && len(s.Else.Statements) == 1 {
		fmt.Fprint(w, " else ")
		renderIfChainTail(w, inner, depth, indent)
		return
	}
	fmt.Fprint(w, " else {\n")
	RenderStmts(w, s.Else.Statements, depth+1)
	fmt.Fprintf(w, "%s}\n", indent)
}

// renderIfChainTail is renderIfChain's continuation form: it assumes
// the caller already wrote " else " on the current line, so it must not
// re-emit the leading indent (which is what produced the mangled
// "} else      if (...)" spelling before this split). It only ever
// renders the chain's tail, never the first statement.
func renderIfChainTail(w io.Writer, s *ir.IfStmt, depth int, indent string) {
	fmt.Fprintf(w, "if (%s) {\n", s.Cond)
	if s.Then != nil {
		RenderStmts(w, s.Then.Statements, depth+1)
	}
	fmt.Fprintf(w, "%s}", indent)
	if s.Else == nil || len(s.Else.Statements) == 0 {
		fmt.Fprintln(w)
		return
	}
	if inner, ok := s.Else.Statements[0].(*ir.IfStmt); ok && len(s.Else.Statements) == 1 {
		fmt.Fprint(w, " else ")
		renderIfChainTail(w, inner, depth, indent)
		return
	}
	fmt.Fprint(w, " else {\n")
	RenderStmts(w, s.Else.Statements, depth+1)
	fmt.Fprintf(w, "%s}\n", indent)
}

// RenderStmts writes stmts as C-like pseudocode to w, indented one
// level ("    ") per depth. Recurses into IfStmt/WhileStmt/DoWhileStmt
// bodies so nested control flow prints in full; every other statement
// type (AssignStmt, ExprStmt, ReturnStmt, BreakStmt, ContinueStmt, ...)
// renders via its own ir.Stmt String() method instead, since none of
// them have anything nested worth recursing into.
//
// Each statement first goes through hoistSharedExprs (see its own doc
// comment): a statement whose expressions form a shared DAG would
// otherwise render exponentially large, since every String() method
// expands a shared node once per reference. Any temps that produces are
// printed immediately before the statement, at the same indent level.
//
// The single shared renderer for every consumer of this package's own
// output - cmd/lifttest (one function at a time) and the pipeline's
// whole-binary decompile (internal/pipeline) - so both stay in sync
// automatically with any future ir.Stmt addition instead of drifting
// into two, subtly different printers.
// maxRenderIndentDepth caps indentation for pathologically deep control
// flow (obfuscated binaries can nest hundreds of blocks). Without a cap a
// single line can carry tens of thousands of spaces; the braces still show
// the exact nesting.
const maxRenderIndentDepth = 32

func renderIndent(depth int) string {
	if depth > maxRenderIndentDepth {
		depth = maxRenderIndentDepth
	}
	if depth < 0 {
		depth = 0
	}
	return strings.Repeat("    ", depth)
}

func RenderStmts(w io.Writer, stmts []ir.Stmt, depth int) {
	indent := renderIndent(depth)
	for _, s := range stmts {
		prelude, s := hoistSharedExprs(s)
		for _, p := range prelude {
			fmt.Fprintf(w, "%s%s\n", indent, p)
		}
		switch v := s.(type) {
		case *ir.IfStmt:
			// A strcmp if/else-if chain is a command dispatcher: fold
			// it into the compact switch form before rendering.
			if sw, ok := tryStringDispatch(v); ok {
				renderSwitch(w, sw, depth, indent)
			} else {
				renderIfChain(w, v, depth, indent)
			}
		case *ir.WhileStmt:
			fmt.Fprintf(w, "%swhile (%s) {\n", indent, v.Cond)
			if v.Body != nil {
				RenderStmts(w, v.Body.Statements, depth+1)
			}
			fmt.Fprintf(w, "%s}\n", indent)
		case *ir.DoWhileStmt:
			fmt.Fprintf(w, "%sdo {\n", indent)
			if v.Body != nil {
				RenderStmts(w, v.Body.Statements, depth+1)
			}
			fmt.Fprintf(w, "%s} while (%s);\n", indent, v.Cond)
		case *ir.SwitchStmt:
			renderSwitch(w, v, depth, indent)
		case *ir.TryStmt:
			renderTry(w, v, depth, indent)
		default:
			fmt.Fprintf(w, "%s%s\n", indent, s)
		}
	}
}

// renderTry writes one try/catch/finally statement - see
// reconstructTryCatch for where the TryStmts it prints come from.
func renderTry(w io.Writer, v *ir.TryStmt, depth int, indent string) {
	fmt.Fprintf(w, "%stry {\n", indent)
	if v.Body != nil {
		RenderStmts(w, v.Body.Statements, depth+1)
	}
	fmt.Fprintf(w, "%s}", indent)
	for _, c := range v.Catches {
		fmt.Fprintf(w, " catch (%s %s) {\n", c.VarType, c.VarName)
		if c.Body != nil {
			RenderStmts(w, c.Body.Statements, depth+1)
		}
		fmt.Fprintf(w, "%s}", indent)
	}
	if v.Finally != nil && len(v.Finally.Statements) > 0 {
		fmt.Fprintf(w, " finally {\n")
		RenderStmts(w, v.Finally.Statements, depth+1)
		fmt.Fprintf(w, "%s}", indent)
	}
	fmt.Fprintln(w)
}

// renderSwitch writes one switch statement (or a folded string
// dispatch - see tryStringDispatch).
func renderSwitch(w io.Writer, v *ir.SwitchStmt, depth int, indent string) {
	fmt.Fprintf(w, "%sswitch (%s) {\n", indent, v.Target)
	for _, c := range v.Cases {
		for _, val := range c.Values {
			fmt.Fprintf(w, "%s    case %s:\n", indent, val)
		}
		if c.Body != nil {
			RenderStmts(w, c.Body.Statements, depth+2)
		}
	}
	if v.Default != nil && len(v.Default.Statements) > 0 {
		fmt.Fprintf(w, "%s    default:\n", indent)
		RenderStmts(w, v.Default.Statements, depth+2)
	}
	fmt.Fprintf(w, "%s}\n", indent)
}

// ---------------------------------------------------------------------------
// Unified pseudo-C translation-unit renderer
// ---------------------------------------------------------------------------
//
// RenderCFunction is the renderer used by the AArch64 --decompile /
// --emit-pseudo path. Unlike the legacy RenderStmts printer (which is
// shared with the Java/DEX IR and therefore keeps the Java-ish
// "x0.field_8" spelling), this renderer emits a complete, syntactically
// valid C function:
//
//   - a dummy function signature with the AAPCS64 x0-x7 arguments;
//   - declarations for every register/local/temporary the body uses;
//   - explicit width-correct dereferences with uintptr_t address
//     arithmetic: *(uint64_t*)((uintptr_t)x8 + 0x3b8);
//   - numeric ((uintptr_t)0x...) address constants instead of the
//     pseudo labels (.data+0x0, .got+0x8);
//   - normalized, function-unique goto labels (LABEL_1, LABEL_2, ...).
//
// Everything here is rendering-only: the lifted IR is not changed, and
// the lifter's CFG/merge/label logic is untouched.

// WriteCFilePreamble writes the fixed prologue shared by every generated
// pseudo-C translation unit. It only defines the fixed-width integer
// types the renderer uses (and a 128-bit storage type for q registers);
// it intentionally does not generate IL2CPP class layouts or other
// per-binary headers.
func WriteCFilePreamble(w io.Writer, sourceName string) {
	sourceName = strings.ReplaceAll(sourceName, "*/", "* /")
	fmt.Fprintf(w, "/*\n * DeStruct pseudo-C output for %s.\n * Unified --emit-pseudo mode: syntactically valid C, generated for\n * analysis and self-contained recompilation.\n */\n", sourceName)
	io.WriteString(w, "#include <stdint.h>\n#include <stddef.h>\n#include <string.h>\n\n")
	io.WriteString(w, "#if defined(__SIZEOF_INT128__)\ntypedef unsigned __int128 ds_uint128;\n#else\ntypedef struct { uint64_t lo; uint64_t hi; } ds_uint128;\n#endif\n\n")
	// Virtual-dispatch helper. The body is exactly the lifted shape:
	// vtable = *(uint64_t**)obj; method = vtable[off/8]; method(args...).
	io.WriteString(w, "#define CALL_VTABLE(obj, off, ...) \\\n")
	io.WriteString(w, "    (((uint64_t (*)())(*(uint64_t*)((uintptr_t)(*(uint64_t*)((uintptr_t)(obj)))) + (off)))(__VA_ARGS__))\n\n")
	io.WriteString(w, "static inline float ds_b2f(uint32_t u) { union { uint32_t u; float f; } v; v.u = u; return v.f; }\n")
	io.WriteString(w, "static inline uint32_t ds_f2b(float f) { union { uint32_t u; float f; } v; v.f = f; return v.u; }\n")
	io.WriteString(w, "static inline double ds_b2d(uint64_t u) { union { uint64_t u; double d; } v; v.u = u; return v.d; }\n")
	io.WriteString(w, "static inline uint64_t ds_d2b(double d) { union { uint64_t u; double d; } v; v.d = d; return v.u; }\n")
	io.WriteString(w, "#define DS_BITCAST_F32(v) ds_b2f((uint32_t)(v))\n")
	io.WriteString(w, "#define DS_BITCAST_U32(v) ds_f2b((float)(v))\n")
	io.WriteString(w, "#define DS_BITCAST_F64(v) ds_b2d((uint64_t)(v))\n")
	io.WriteString(w, "#define DS_BITCAST_U64(v) ds_d2b((double)(v))\n\n")
	// TPIDR_EL0 accesses (Android TLS: stack canary, errno, thread-local
	// variables) become indexes into this zero-initialized block. The
	// pointer sits in the middle so both positive and negative TLS
	// offsets stay inside the array.
	io.WriteString(w, "extern unsigned char ds_tls[];\n")
	io.WriteString(w, "#define DS_TLS_BASE ((uintptr_t)(ds_tls + 0x8000))\n")
	io.WriteString(w, "extern uint64_t ds_outlined_ctx[10];\n")
	io.WriteString(w, "extern uint64_t ds_outlined_gpr[19];\n")
	io.WriteString(w, "extern uint64_t ds_outlined_vec[32];\n")
	io.WriteString(w, "extern unsigned char ds_outlined_stack[];\n")
	io.WriteString(w, "extern uint64_t DS_TARGET(uintptr_t);\n")
	io.WriteString(w, "#define DS_RETURN_ADDRESS() ((uint64_t)(uintptr_t)__builtin_return_address(0))\n")
	io.WriteString(w, "extern uintptr_t ds_outlined_sp;\n")
	io.WriteString(w, "extern uintptr_t ds_outlined_fp;\n")
	io.WriteString(w, "#define DS_OUTLINED_STACK ((uintptr_t)ds_outlined_stack)\n")
	io.WriteString(w, "#define DS_OUTLINED_STACK_SP ((uintptr_t)(ds_outlined_stack + 0x8000))\n")
	// Each dispatcher invocation allocates its own frame on the C stack,
	// so nested outlined dispatches cannot clobber an outer frame.
	io.WriteString(w, "#define DS_OUTLINED_FRAME_SIZE ((size_t)0x8000)\n")
	io.WriteString(w, "#define DS_OUTLINED_FRAME_ALLOC() ((uintptr_t)__builtin_alloca(DS_OUTLINED_FRAME_SIZE) + (DS_OUTLINED_FRAME_SIZE >> 1))\n")
	io.WriteString(w, "#define DS_OUTLINED_FRAME_RESET(spv) memset((void*)((uintptr_t)(spv) - (DS_OUTLINED_FRAME_SIZE >> 1)), 0, DS_OUTLINED_FRAME_SIZE)\n\n")
	// Lane-wise vector helpers. The IR keeps q-registers as ds_uint128,
	// so these reinterpret the same 16 bytes with the arrangement named
	// in the suffix (4s, 2d, 8h, 16b).
	io.WriteString(w, "typedef struct { float e[4]; } ds_f32x4;\n")
	io.WriteString(w, "typedef struct { double e[2]; } ds_f64x2;\n")
	io.WriteString(w, "typedef struct { uint8_t e[16]; } ds_u8x16;\n")
	io.WriteString(w, "typedef struct { uint16_t e[8]; } ds_u16x8;\n")
	io.WriteString(w, "typedef struct { uint32_t e[4]; } ds_u32x4;\n")
	io.WriteString(w, "typedef struct { uint64_t e[2]; } ds_u64x2;\n")
	io.WriteString(w, `#define DS_DEFINE_VEC_BIN(name, T, N, OP) \
static inline ds_uint128 name(ds_uint128 a, ds_uint128 b) { \
    union { ds_uint128 q; T e[N]; } ua, ub, ur; \
    ua.q = a; ub.q = b; \
    for (int i = 0; i < N; i++) ur.e[i] = ua.e[i] OP ub.e[i]; \
    return ur.q; \
}
`)
	io.WriteString(w, `#define DS_DEFINE_VEC_FMA(name, T, N, SIGN) \
static inline ds_uint128 name(ds_uint128 a, ds_uint128 b, ds_uint128 c) { \
    union { ds_uint128 q; T e[N]; } ua, ub, uc, ur; \
    ua.q = a; ub.q = b; uc.q = c; \
    for (int i = 0; i < N; i++) ur.e[i] = ua.e[i] SIGN ub.e[i] * uc.e[i]; \
    return ur.q; \
}
`)
	io.WriteString(w, `#define DS_DEFINE_VEC_DUP(name, T, N) \
static inline ds_uint128 name(T x) { \
    union { ds_uint128 q; T e[N]; } u; \
    for (int i = 0; i < N; i++) u.e[i] = x; \
    return u.q; \
}
`)
	for _, d := range []struct {
		name string
		t    string
		n    int
	}{
		{"F32X4", "float", 4},
		{"F64X2", "double", 2},
	} {
		fmt.Fprintf(w, "DS_DEFINE_VEC_BIN(ds_vadd_%s, %s, %d, +)\n", strings.ToLower(d.name), d.t, d.n)
		fmt.Fprintf(w, "DS_DEFINE_VEC_BIN(ds_vsub_%s, %s, %d, -)\n", strings.ToLower(d.name), d.t, d.n)
		fmt.Fprintf(w, "DS_DEFINE_VEC_BIN(ds_vmul_%s, %s, %d, *)\n", strings.ToLower(d.name), d.t, d.n)
		if d.name == "F32X4" || d.name == "F64X2" {
			fmt.Fprintf(w, "DS_DEFINE_VEC_BIN(ds_vdiv_%s, %s, %d, /)\n", strings.ToLower(d.name), d.t, d.n)
		}
		fmt.Fprintf(w, "DS_DEFINE_VEC_FMA(ds_vfma_%s, %s, %d, +)\n", strings.ToLower(d.name), d.t, d.n)
		fmt.Fprintf(w, "DS_DEFINE_VEC_FMA(ds_vfms_%s, %s, %d, -)\n", strings.ToLower(d.name), d.t, d.n)
	}
	for _, d := range []struct {
		name string
		t    string
		n    int
	}{
		{"U8X16", "uint8_t", 16},
		{"U16X8", "uint16_t", 8},
		{"U32X4", "uint32_t", 4},
		{"U64X2", "uint64_t", 2},
	} {
		fmt.Fprintf(w, "DS_DEFINE_VEC_BIN(ds_vadd_%s, %s, %d, +)\n", strings.ToLower(d.name), d.t, d.n)
		fmt.Fprintf(w, "DS_DEFINE_VEC_BIN(ds_vsub_%s, %s, %d, -)\n", strings.ToLower(d.name), d.t, d.n)
		fmt.Fprintf(w, "DS_DEFINE_VEC_DUP(ds_vdup_%s, %s, %d)\n", strings.ToLower(d.name), d.t, d.n)
	}
	io.WriteString(w, "\n")
}

// WriteCFilePreambleWithImage is WriteCFilePreamble plus the original ELF
// load-image mapping used by DS_ADDR. imageBase is the lowest virtual
// address covered by the linked ds_image blob.
func WriteCFilePreambleWithImage(w io.Writer, sourceName string, imageBase, imageSize uint64) {
	WriteCFilePreamble(w, sourceName)
	fmt.Fprintf(w, "extern unsigned char ds_image[];\n")
	fmt.Fprintf(w, "#define DS_IMAGE_BASE ((uintptr_t)0x%x)\n", imageBase)
	fmt.Fprintf(w, "#define DS_IMAGE_SIZE ((size_t)0x%x)\n", imageSize)
	io.WriteString(w, "#define DS_ADDR(a) ((uintptr_t)(ds_image + ((uintptr_t)(a) - DS_IMAGE_BASE)))\n\n")
}

// CRenderOptions controls the readability passes applied while emitting
// the unified pseudo-C translation unit.
type CRenderOptions struct {
	// Offsets, when non-nil, enables IL2CPP field-name comments on
	// non-zero memory displacements.
	Offsets *OffsetDB
	// OffsetComments appends "/* Class::field */" after a matching
	// memory access. It only has an effect when Offsets is set.
	OffsetComments bool
	// SimplifyVTableCalls rewrites the nested vtable-load/indirect-call
	// shape into CALL_VTABLE(obj, offset, args...).
	SimplifyVTableCalls bool
	// ReduceGotos runs the local goto/control-flow reduction pass.
	ReduceGotos bool
	// CharConstants renders printable integer constants in the ASCII
	// range as character literals with a hex comment.
	CharConstants bool
	// AddressComments appends /* ADDR */ to large numeric address
	// constants.
	AddressComments bool
	// LocalTypes maps recovered source local names to their C types
	// ("int32_t", "float", ...). Empty leaves the name-based defaults.
	LocalTypes map[string]string
	// ParamNames/ParamTypes optionally override the generic x0..x7
	// parameter list with DWARF-derived names and C types.
	ParamNames []string
	ParamTypes []string
	// ReturnType optionally overrides the default uint64_t return type.
	ReturnType string
	// ImageBase, when HasImage is true, is the lowest virtual address of
	// the original ELF load image. Absolute address constants render as
	// DS_ADDR(orig), indexing a reconstructed image. Kept for callers
	// that still emit the legacy single-blob layout.
	ImageBase uint64
	HasImage  bool
	// DataAddr resolves an original data address to a generated C
	// object expression, e.g. ((uintptr_t)(ds_rodata_0 + 0x40)). When
	// set it takes precedence over HasImage, so the recompiled program
	// does not need a copy of the original load image.
	DataAddr func(uint64) (string, bool)
	// FunctionPtr resolves an address that names a callable entry point
	// to its emitted C symbol. Such addresses render as &sub_<addr> /
	// &ext_<name> instead of a pointer into reconstructed data.
	FunctionPtr func(uint64) (string, bool)
}

// RenderCFunction writes one lifted function as a complete C function
// definition with the default (no readability passes) options.
func RenderCFunction(w io.Writer, name string, stmts []ir.Stmt) {
	RenderCFunctionWithOptions(w, name, stmts, CRenderOptions{})
}

// RenderCFunctionWithOptions writes one lifted function as a complete C
// function definition. name is the symbol/discovered name from the
// pipeline; it is sanitized to a valid C identifier. The return type is
// uint64_t rather than void because liftRet emits "return <value>" for
// functions whose result is read in w0/x0.
func RenderCFunctionWithOptions(w io.Writer, name string, stmts []ir.Stmt, opts CRenderOptions) {
	stmts = OptimizeForC(stmts, COptimizerOptions{
		SimplifyVTableCalls: opts.SimplifyVTableCalls,
		ReduceGotos:         opts.ReduceGotos,
	})
	r := newCRenderer(name)
	r.offsets = opts.Offsets
	r.offsetComments = opts.OffsetComments && opts.Offsets != nil
	r.charConstants = opts.CharConstants
	r.addressComments = opts.AddressComments
	r.localTypes = opts.LocalTypes
	r.paramNames = opts.ParamNames
	r.paramTypes = opts.ParamTypes
	r.returnType = opts.ReturnType
	r.imageBase = opts.ImageBase
	r.hasImage = opts.HasImage
	r.dataAddr = opts.DataAddr
	r.functionPtr = opts.FunctionPtr
	r.rawAddrs = 0
	r.scanStmts(stmts)
	r.stackBuffer = usesLocalVar(stmts, "sp") && !usesLocalVar(stmts, dsOutlinedSP)

	var body bytes.Buffer
	r.stmtList(&body, stmts, 1)
	r.emitMissingLabels(&body, "    ")

	r.chooseParams()

	funcSignatureReturn := "uint64_t"
	if r.returnType != "" && r.returnType != "void" {
		funcSignatureReturn = r.returnType
	}
	fmt.Fprintf(w, "%s %s(", funcSignatureReturn, r.funcName)
	for i := 0; i < 8; i++ {
		if i > 0 {
			io.WriteString(w, ", ")
		}
		typ := "uint64_t"
		if i < len(r.paramTypes) && r.paramTypes[i] != "" {
			typ = r.paramTypes[i]
		}
		fmt.Fprintf(w, "%s %s", typ, r.params[i])
	}
	io.WriteString(w, ")\n{\n")

	r.writePrototypes(w)
	r.writeDecls(w)
	if body.Len() > 0 {
		_, _ = io.Copy(w, &body)
	}
	io.WriteString(w, "}\n\n")
}

// cRenderer holds the per-function state of the unified pseudo-C
// renderer: name maps, declaration collection, and label numbering.
type cRenderer struct {
	funcName string

	tmpCounter *int

	varNames     map[string]string // original IR name -> sanitized C name
	origByMapped map[string]string // sanitized C name -> original IR name
	varTypes     map[string]string // sanitized C name -> C declaration type
	localTypes   map[string]string // original source name -> recovered C type
	paramNames   []string          // optional DWARF names for x0..x7
	paramTypes   []string          // optional DWARF C types for x0..x7
	returnType   string            // optional DWARF return type
	usedOrig     map[string]bool   // original names seen in the body
	explicit     map[string]bool   // originals declared by VarDeclStmt
	paramSet     map[string]bool   // sanitized parameter names
	params       [8]string

	labels   map[string]string // original label -> normalized LABEL_n
	labelSeq int
	emitted  map[string]bool // normalized labels already defined
	gotoSeen map[string]bool
	gotoSeq  []string

	calls map[string]bool // sanitized callee names needing a prototype

	offsets         *OffsetDB
	offsetComments  bool
	charConstants   bool
	addressComments bool
	imageBase       uint64
	hasImage        bool
	dataAddr        func(uint64) (string, bool)
	functionPtr     func(uint64) (string, bool)
	rawAddrs        int
	stackBuffer     bool
}

func newCRenderer(name string) *cRenderer {
	r := &cRenderer{
		funcName:     safeCIdent(name),
		tmpCounter:   new(int),
		varNames:     make(map[string]string),
		origByMapped: make(map[string]string),
		varTypes:     make(map[string]string),
		usedOrig:     make(map[string]bool),
		explicit:     make(map[string]bool),
		paramSet:     make(map[string]bool),
		labels:       make(map[string]string),
		emitted:      make(map[string]bool),
		gotoSeen:     make(map[string]bool),
		calls:        make(map[string]bool),
	}
	if r.funcName == "" {
		r.funcName = "sub_unknown"
	}
	return r
}

// safeCIdent turns an arbitrary symbol/IR name into a valid C identifier.
func safeCIdent(name string) string {
	var b strings.Builder
	for i, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r == '_':
			b.WriteRune(r)
		case r >= '0' && r <= '9':
			if i == 0 {
				b.WriteByte('_')
			}
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	out := b.String()
	if out == "" {
		return ""
	}
	if cKeywords[out] {
		out = "_" + out
	}
	return out
}

var cKeywords = map[string]bool{
	"auto": true, "break": true, "case": true, "char": true,
	"const": true, "continue": true, "default": true, "do": true,
	"double": true, "else": true, "enum": true, "extern": true,
	"float": true, "for": true, "goto": true, "if": true,
	"inline": true, "int": true, "long": true, "register": true,
	"restrict": true, "return": true, "short": true, "signed": true,
	"sizeof": true, "static": true, "struct": true, "switch": true,
	"typedef": true, "union": true, "unsigned": true, "void": true,
	"volatile": true, "while": true, "_Alignas": true, "_Alignof": true,
	"_Atomic": true, "_Bool": true, "_Complex": true, "_Generic": true,
	"_Imaginary": true, "_Noreturn": true, "_Static_assert": true,
	"_Thread_local": true,
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// cVarType picks the C storage type for a pseudo variable from its name.
// x/w/q/d/s/h/bN are the physical register files; the synthetic local_N,
// var_N, fvar_N and tmpN names are integer scratch storage.
func cVarType(name string) string {
	if len(name) >= 2 && allDigits(name[1:]) {
		switch name[0] {
		case 'x':
			return "uint64_t"
		case 'w':
			return "uint32_t"
		case 'q':
			return "ds_uint128"
		case 'd':
			return "double"
		case 's':
			return "float"
		case 'h':
			return "uint16_t"
		case 'b':
			return "uint8_t"
		}
	}
	switch {
	case name == "this", name == "null_ptr", name == "sp", name == "fp", name == "lr":
		return "uintptr_t"
	case strings.HasPrefix(name, "flocal_"):
		return "float"
	case strings.HasPrefix(name, "dlocal_"):
		return "double"
	case strings.HasPrefix(name, "var_"), strings.HasPrefix(name, "fvar_"),
		strings.HasPrefix(name, "local_"), strings.HasPrefix(name, "tmp"):
		return "int64_t"
	default:
		return "uint64_t"
	}
}

// cTypeForWidth is il2cppCastType's C-renderer counterpart, extended with
// the 16-byte q-register width.
func cTypeForWidth(width int) string {
	switch width {
	case 1:
		return "uint8_t"
	case 2:
		return "uint16_t"
	case 4:
		return "uint32_t"
	case 16:
		return "ds_uint128"
	default:
		return "uint64_t"
	}
}

func (r *cRenderer) useVar(raw string) string {
	if raw == "" {
		raw = "_unnamed"
	}
	// ds_outlined_* names are extern globals declared by the preamble,
	// not synthesized locals.
	if raw == dsOutlinedCtx || raw == dsOutlinedGPR || raw == dsOutlinedVec ||
		raw == dsOutlinedSP || raw == dsOutlinedFP {
		r.varNames[raw] = raw
		r.origByMapped[raw] = raw
		r.usedOrig[raw] = true
		r.explicit[raw] = true
		return raw
	}
	if mapped, ok := r.varNames[raw]; ok {
		r.usedOrig[raw] = true
		return mapped
	}
	base := safeCIdent(raw)
	if base == "" {
		base = "_unnamed"
	}
	mapped := base
	for n := 2; ; n++ {
		other, exists := r.origByMapped[mapped]
		if !exists || other == raw {
			break
		}
		mapped = fmt.Sprintf("%s_%d", base, n)
	}
	r.varNames[raw] = mapped
	r.origByMapped[mapped] = raw
	r.usedOrig[raw] = true
	if !r.explicit[raw] {
		typ := cVarType(raw)
		if t, ok := r.localTypes[raw]; ok && t != "" {
			typ = t
		}
		r.varTypes[mapped] = typ
	}
	return mapped
}

func (r *cRenderer) markExplicit(raw string) {
	if raw == "" {
		return
	}
	r.explicit[raw] = true
	r.useVar(raw)
}

func (r *cRenderer) chooseParams() {
	for i := 0; i < 8; i++ {
		if i < len(r.paramNames) && r.paramNames[i] != "" {
			raw := r.paramNames[i]
			mapped := r.useVar(raw)
			typ := "uint64_t"
			if i < len(r.paramTypes) && r.paramTypes[i] != "" {
				typ = r.paramTypes[i]
			}
			r.varTypes[mapped] = typ
			r.params[i] = mapped
			r.paramSet[mapped] = true
			r.explicit[raw] = true
			continue
		}
		x := "x" + strconv.Itoa(i)
		a := "arg" + strconv.Itoa(i)
		chosen := x
		if r.usedOrig[a] && !r.usedOrig[x] {
			if mapped, ok := r.varNames[a]; ok {
				chosen = mapped
			} else {
				chosen = a
			}
		} else if mapped, ok := r.varNames[x]; ok {
			chosen = mapped
		}
		r.params[i] = chosen
		r.paramSet[chosen] = true
	}
}

func (r *cRenderer) writePrototypes(w io.Writer) {
	names := make([]string, 0, len(r.calls))
	for name := range r.calls {
		if name == r.funcName || name == "CALL_VTABLE" || strings.HasPrefix(name, "DS_") ||
			strings.HasPrefix(name, "ds_v") || r.paramSet[name] {
			continue
		}
		if _, isVar := r.varTypes[name]; isVar {
			continue
		}
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		fmt.Fprintf(w, "    extern uint64_t %s();\n", name)
	}
}

func (r *cRenderer) writeDecls(w io.Writer) {
	typeOrder := []string{
		"uint64_t", "uint32_t", "uint16_t", "uint8_t",
		"int64_t", "uintptr_t", "ds_uint128",
	}
	groups := make(map[string][]string)
	for name, typ := range r.varTypes {
		orig := r.origByMapped[name]
		if r.paramSet[name] || r.explicit[orig] {
			continue
		}
		groups[typ] = append(groups[typ], name)
	}
	seen := make(map[string]bool)
	for _, typ := range typeOrder {
		seen[typ] = true
		names := groups[typ]
		if r.stackBuffer {
			kept := names[:0]
			for _, name := range names {
				if name != "sp" {
					kept = append(kept, name)
				}
			}
			names = kept
		}
		if len(names) == 0 {
			continue
		}
		sort.Strings(names)
		fmt.Fprintf(w, "    %s %s;\n", typ, initializedDeclList(names, typ))
	}
	if r.stackBuffer {
		// A function that uses sp as a real pointer (stack arrays,
		// aliased frame pointers, outlined helpers) needs actual
		// storage; declaring sp = 0 made every such access a null
		// dereference. The buffer is centered so negative and positive
		// frame offsets both stay in bounds.
		io.WriteString(w, "    unsigned char ds_stack_frame[0x10000] __attribute__((aligned(16)));\n")
		io.WriteString(w, "    uintptr_t sp = (uintptr_t)(ds_stack_frame + 0x8000);\n")
	}
	// Any unexpected declaration type (a VarDeclStmt-inferred type, say)
	// still gets a deterministic line rather than being dropped.
	var extra []string
	for typ := range groups {
		if !seen[typ] {
			extra = append(extra, typ)
		}
	}
	sort.Strings(extra)
	for _, typ := range extra {
		names := groups[typ]
		sort.Strings(names)
		fmt.Fprintf(w, "    %s %s;\n", typ, initializedDeclList(names, typ))
	}
}

// initializedDeclList renders "a = 0, b = 0": every synthesized local and
// register placeholder starts zeroed, matching Unicorn's zero-filled
// registers/stack and avoiding nondeterministic garbage reads.
func initializedDeclList(names []string, typ string) string {
	zero := " = 0"
	if typ == "ds_uint128" {
		zero = " = {0}"
	}
	parts := make([]string, len(names))
	for i, name := range names {
		parts[i] = name + zero
	}
	return strings.Join(parts, ", ")
}

func (r *cRenderer) labelFor(orig string) string {
	if l, ok := r.labels[orig]; ok {
		return l
	}
	r.labelSeq++
	l := fmt.Sprintf("LABEL_%d", r.labelSeq)
	r.labels[orig] = l
	return l
}

func (r *cRenderer) emitLabel(orig string) string {
	l := r.labelFor(orig)
	if r.emitted[l] {
		r.labelSeq++
		l = fmt.Sprintf("LABEL_%d", r.labelSeq)
	}
	r.emitted[l] = true
	return l
}

func (r *cRenderer) noteGoto(orig string) {
	r.labelFor(orig)
	if !r.gotoSeen[orig] {
		r.gotoSeen[orig] = true
		r.gotoSeq = append(r.gotoSeq, orig)
	}
}

// emitMissingLabels defines any goto target the lifted IR referenced
// without ever emitting the matching LabelStmt (a merge/loop label
// dropped by CFG simplification). C requires every goto target to have
// a label in the same function; placing the missing ones at the end
// keeps the translation unit valid while preserving the jump's meaning
// (fall out of the function's current path).
func (r *cRenderer) emitMissingLabels(w *bytes.Buffer, indent string) {
	for _, orig := range r.gotoSeq {
		l := r.labels[orig]
		if l == "" || r.emitted[l] {
			continue
		}
		fmt.Fprintf(w, "%s%s:;\n", indent, l)
		r.emitted[l] = true
	}
}

// FunctionCName returns the C identifier emitted for a lifted function
// name (DWARF names may contain namespace separators).
func FunctionCName(raw string) string {
	return safeCIdent(raw)
}

// ExternalCName returns the C symbol used for an imported function in the
// generated pseudo-C (the "ext_" prefix avoids colliding with builtins).
func ExternalCName(raw string) string {
	return "ext_" + safeCIdent(raw)
}

func isVectorHelper(name string) bool {
	for _, prefix := range []string{
		"ds_vadd_", "ds_vsub_", "ds_vmul_", "ds_vdiv_",
		"ds_vfma_", "ds_vfms_", "ds_vdup_",
	} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

func (r *cRenderer) callName(raw string) string {
	name := safeCIdent(raw)
	if name == "" {
		name = "sub_unknown"
	}
	// libc/C++ names (strlen, fopen, std::... ) collide with compiler
	// builtins and library prototypes; the declarations here are the
	// deliberately unprototyped "extern uint64_t name();" form, so give
	// external calls a distinct prefix. Calls to lifted sub_/func_
	// symbols keep their names, matching the dummy definitions and the
	// existing pseudo-C vocabulary.
	// Generated helper names from the preamble are not unresolved
	// external symbols. Vector helpers are declared there in lowercase
	// (ds_vadd_f32x4, ...), while the IR spells them DS_VADD_F32X4.
	if strings.HasPrefix(name, "DS_V") {
		lower := strings.ToLower(name)
		if isVectorHelper(lower) {
			r.calls[lower] = true
			return lower
		}
	}
	if strings.HasPrefix(name, "DS_") {
		r.calls[name] = true
		return name
	}
	if name != "CALL_VTABLE" && !strings.HasPrefix(name, "sub_") && !strings.HasPrefix(name, "func_") {
		name = "ext_" + name
	}
	r.calls[name] = true
	return name
}

func (r *cRenderer) scanStmts(stmts []ir.Stmt) {
	for _, s := range stmts {
		switch v := s.(type) {
		case *ir.IfStmt:
			if v.Then != nil {
				r.scanStmts(v.Then.Statements)
			}
			if v.Else != nil {
				r.scanStmts(v.Else.Statements)
			}
		case *ir.WhileStmt:
			if v.Body != nil {
				r.scanStmts(v.Body.Statements)
			}
		case *ir.DoWhileStmt:
			if v.Body != nil {
				r.scanStmts(v.Body.Statements)
			}
		case *ir.ForStmt:
			if v.Body != nil {
				r.scanStmts(v.Body.Statements)
			}
		case *ir.ForEachStmt:
			if v.Body != nil {
				r.scanStmts(v.Body.Statements)
			}
		case *ir.SwitchStmt:
			for _, c := range v.Cases {
				if c != nil && c.Body != nil {
					r.scanStmts(c.Body.Statements)
				}
			}
			if v.Default != nil {
				r.scanStmts(v.Default.Statements)
			}
		case *ir.TryStmt:
			if v.Body != nil {
				r.scanStmts(v.Body.Statements)
			}
			for _, c := range v.Catches {
				if c != nil && c.Body != nil {
					r.scanStmts(c.Body.Statements)
				}
			}
			if v.Finally != nil {
				r.scanStmts(v.Finally.Statements)
			}
		case *ir.BlockStmt:
			if v.Block != nil {
				r.scanStmts(v.Block.Statements)
			}
		case *ir.VarDeclStmt:
			r.markExplicit(v.Name)
		case *ir.LabelStmt:
			r.labelFor(v.Name)
		}
	}
}

func (r *cRenderer) stmtList(w *bytes.Buffer, stmts []ir.Stmt, depth int) {
	indent := renderIndent(depth)
	for _, s := range stmts {
		if s == nil {
			continue
		}
		prelude, s := hoistSharedExprsWithCounter(s, r.tmpCounter)
		for _, p := range prelude {
			r.stmt(w, p, depth, indent)
		}
		r.stmt(w, s, depth, indent)
	}
}

func (r *cRenderer) stmt(w *bytes.Buffer, s ir.Stmt, depth int, indent string) {
	if s == nil {
		return
	}
	switch v := s.(type) {
	case *ir.IfStmt:
		r.ifChain(w, v, depth, indent, false)
	case *ir.WhileStmt:
		cond := "1"
		if v.Cond != nil {
			cond = r.expr(v.Cond)
		}
		fmt.Fprintf(w, "%swhile (%s) {\n", indent, cond)
		if v.Body != nil {
			r.stmtList(w, v.Body.Statements, depth+1)
		}
		fmt.Fprintf(w, "%s}\n", indent)
	case *ir.DoWhileStmt:
		cond := "1"
		if v.Cond != nil {
			cond = r.expr(v.Cond)
		}
		fmt.Fprintf(w, "%sdo {\n", indent)
		if v.Body != nil {
			r.stmtList(w, v.Body.Statements, depth+1)
		}
		fmt.Fprintf(w, "%s} while (%s);\n", indent, cond)
	case *ir.SwitchStmt:
		r.switchStmt(w, v, depth, indent)
	case *ir.TryStmt:
		r.tryStmt(w, v, depth, indent)
	case *ir.ForStmt:
		init := r.inlineStmt(v.Init)
		cond := "1"
		if v.Cond != nil {
			cond = r.expr(v.Cond)
		}
		post := r.inlineStmt(v.Post)
		fmt.Fprintf(w, "%sfor (%s; %s; %s) {\n", indent, init, cond, post)
		if v.Body != nil {
			r.stmtList(w, v.Body.Statements, depth+1)
		}
		fmt.Fprintf(w, "%s}\n", indent)
	case *ir.ForEachStmt:
		fmt.Fprintf(w, "%s/* for each %s %s in %s */\n%s{\n", indent, cTypeName(v.VarType), safeCIdent(v.VarName), r.expr(v.Expr), indent)
		if v.Body != nil {
			r.stmtList(w, v.Body.Statements, depth+1)
		}
		fmt.Fprintf(w, "%s}\n", indent)
	case *ir.BlockStmt:
		fmt.Fprintf(w, "%s{\n", indent)
		if v.Block != nil {
			r.stmtList(w, v.Block.Statements, depth+1)
		}
		fmt.Fprintf(w, "%s}\n", indent)
	case *ir.LabelStmt:
		fmt.Fprintf(w, "%s%s:;\n", indent, r.emitLabel(v.Name))
	case *ir.GotoStmt:
		r.noteGoto(v.Label)
		fmt.Fprintf(w, "%sgoto %s;\n", indent, r.labelFor(v.Label))
	default:
		fmt.Fprintf(w, "%s%s;\n", indent, r.inlineStmt(s))
	}
}

func (r *cRenderer) ifChain(w *bytes.Buffer, s *ir.IfStmt, depth int, indent string, tail bool) {
	cond := "1"
	if s.Cond != nil {
		cond = r.expr(s.Cond)
	}
	if tail {
		fmt.Fprintf(w, "if (%s) {\n", cond)
	} else {
		fmt.Fprintf(w, "%sif (%s) {\n", indent, cond)
	}
	if s.Then != nil {
		r.stmtList(w, s.Then.Statements, depth+1)
	}
	fmt.Fprintf(w, "%s}", indent)
	if s.Else == nil || len(s.Else.Statements) == 0 {
		fmt.Fprintln(w)
		return
	}
	if inner, ok := s.Else.Statements[0].(*ir.IfStmt); ok && len(s.Else.Statements) == 1 {
		fmt.Fprint(w, " else ")
		r.ifChain(w, inner, depth, indent, true)
		return
	}
	fmt.Fprint(w, " else {\n")
	r.stmtList(w, s.Else.Statements, depth+1)
	fmt.Fprintf(w, "%s}\n", indent)
}

func stmtEndsTerminally(s ir.Stmt) bool {
	switch s.(type) {
	case *ir.ReturnStmt, *ir.GotoStmt, *ir.BreakStmt, *ir.ContinueStmt, *ir.ThrowStmt:
		return true
	}
	return false
}

func blockEndsTerminally(b *ir.Block) bool {
	if b == nil || len(b.Statements) == 0 {
		return false
	}
	return stmtEndsTerminally(b.Statements[len(b.Statements)-1])
}

func (r *cRenderer) switchStmt(w *bytes.Buffer, v *ir.SwitchStmt, depth int, indent string) {
	target := "0"
	if v.Target != nil {
		target = r.expr(v.Target)
	}
	fmt.Fprintf(w, "%sswitch (%s) {\n", indent, target)
	for _, c := range v.Cases {
		if c == nil {
			continue
		}
		stringCase := false
		for _, val := range c.Values {
			if _, ok := val.(*ir.StringLit); ok {
				// C switch labels are integer constants; string
				// dispatch does not belong in a switch. Keep the value
				// visible as a comment and fall through to the body.
				fmt.Fprintf(w, "%s    /* case %s: (string dispatch) */\n", indent, r.expr(val))
				stringCase = true
				continue
			}
			fmt.Fprintf(w, "%s    case %s:\n", indent, r.expr(val))
		}
		if c.Body != nil {
			r.stmtList(w, c.Body.Statements, depth+2)
		}
		if !c.Fallthrough && !stringCase && c.Body != nil && !blockEndsTerminally(c.Body) {
			fmt.Fprintf(w, "%s        break;\n", indent)
		}
	}
	if v.Default != nil && len(v.Default.Statements) > 0 {
		fmt.Fprintf(w, "%s    default:\n", indent)
		r.stmtList(w, v.Default.Statements, depth+2)
	}
	fmt.Fprintf(w, "%s}\n", indent)
}

func (r *cRenderer) tryStmt(w *bytes.Buffer, v *ir.TryStmt, depth int, indent string) {
	fmt.Fprintf(w, "%s/* try */\n%s{\n", indent, indent)
	if v.Body != nil {
		r.stmtList(w, v.Body.Statements, depth+1)
	}
	fmt.Fprintf(w, "%s}\n", indent)
	for _, c := range v.Catches {
		if c == nil {
			continue
		}
		fmt.Fprintf(w, "%s/* catch (%s %s) */\n%s{\n", indent, cTypeName(c.VarType), safeCIdent(c.VarName), indent)
		if c.Body != nil {
			r.stmtList(w, c.Body.Statements, depth+1)
		}
		fmt.Fprintf(w, "%s}\n", indent)
	}
	if v.Finally != nil && len(v.Finally.Statements) > 0 {
		fmt.Fprintf(w, "%s/* finally */\n%s{\n", indent, indent)
		r.stmtList(w, v.Finally.Statements, depth+1)
		fmt.Fprintf(w, "%s}\n", indent)
	}
}

func (r *cRenderer) inlineStmt(s ir.Stmt) string {
	switch v := s.(type) {
	case nil:
		return ""
	case *ir.AssignStmt:
		return r.expr(v.Target) + " = " + r.expr(v.Value)
	case *ir.ExprStmt:
		return r.expr(v.Expr)
	case *ir.VarDeclStmt:
		name := r.useVar(v.Name)
		decl := cTypeName(v.Type) + " " + name
		if v.Init != nil {
			decl += " = " + r.expr(v.Init)
		}
		return decl
	case *ir.ReturnStmt:
		if v.Value == nil {
			return "return 0"
		}
		return "return " + r.expr(v.Value)
	case *ir.BreakStmt:
		return "break"
	case *ir.ContinueStmt:
		return "continue"
	case *ir.GotoStmt:
		r.noteGoto(v.Label)
		return "goto " + r.labelFor(v.Label)
	case *ir.LabelStmt:
		return r.labelFor(v.Name)
	case *ir.ThrowStmt:
		return "0 /* throw */"
	default:
		return "/* unsupported statement */"
	}
}

func (r *cRenderer) exprList(list []ir.Expr) string {
	parts := make([]string, len(list))
	for i, e := range list {
		parts[i] = r.expr(e)
	}
	return strings.Join(parts, ", ")
}

// callArgs renders a call's argument list. Internal sub_/func_ callees
// have a fixed eight-argument definition in this translation unit (the
// dummy AAPCS64 signature), so short calls are padded with zeroes to
// keep C's prototype checking happy. External calls use the unprototyped
// "extern uint64_t name();" form and are left exactly as lifted.
func (r *cRenderer) callArgs(fn string, args []ir.Expr) string {
	if fn != "CALL_VTABLE" && (strings.HasPrefix(fn, "sub_") || strings.HasPrefix(fn, "func_")) {
		for len(args) < 8 {
			args = append(args, &ir.IntLit{Value: 0})
		}
	}
	return r.exprList(args)
}

func (r *cRenderer) exprParen(e ir.Expr) string {
	s := r.expr(e)
	switch e.(type) {
	case *ir.BinaryExpr, *ir.TernaryExpr:
		return "(" + s + ")"
	}
	return s
}

// dsTLSBaseLabel marks a TPIDR_EL0-derived address. The renderer spells it
// as the DS_TLS_BASE macro instead of a numeric address.
const dsTLSBaseLabel = "DS_TLS_BASE"

// addrExpr renders an AddrLit. The precedence is: symbolic TLS/outlined
// addresses, then a decompiled function entry, then a generated data
// object, then the legacy whole-image blob, then a plain numeric pointer.
// Inside a DS_TARGET argument rawAddrs keeps code bases numeric: the
// resolver expects original virtual addresses, not linked C function
// addresses plus a table offset.
func (r *cRenderer) addrExpr(v *ir.AddrLit) string {
	if v.Label == dsTLSBaseLabel {
		return dsTLSBaseLabel
	}
	if v.Label == dsOutlinedStackLabel || v.Label == dsOutlinedStackSP {
		return v.Label
	}
	raw := r.rawAddrs > 0
	if !raw && r.functionPtr != nil {
		if name, ok := r.functionPtr(v.Value); ok && name != "" {
			r.calls[name] = true
			s := "(uintptr_t)&" + name
			if r.addressComments && v.Value >= 0x10000 {
				s += " /* ADDR */"
			}
			return s
		}
	}
	if !raw && r.dataAddr != nil {
		if s, ok := r.dataAddr(v.Value); ok && s != "" {
			if r.addressComments && v.Value >= 0x10000 {
				s += " /* ADDR */"
			}
			return s
		}
	}
	var s string
	if r.hasImage && !raw {
		s = fmt.Sprintf("DS_ADDR(0x%x)", v.Value)
	} else {
		s = fmt.Sprintf("((uintptr_t)0x%x)", v.Value)
	}
	if r.addressComments && v.Value >= 0x10000 {
		s += " /* ADDR */"
	}
	return s
}

func (r *cRenderer) addressBase(e ir.Expr, rendered string) string {
	switch v := e.(type) {
	case *ir.LocalVar:
		return "(uintptr_t)" + r.useVar(v.Name)
	case *ir.AddrLit:
		return r.addrExpr(v)
	default:
		return "(uintptr_t)(" + rendered + ")"
	}
}

func (r *cRenderer) fieldAccess(v *ir.FieldAccess) string {
	obj := "0"
	if v.Object != nil {
		obj = r.expr(v.Object)
	}
	if v.FieldName != "" && v.TypeName != "" {
		typ := SanitizeCType(v.TypeName)
		field := safeCIdent(v.FieldName)
		return r.withFieldComment(fmt.Sprintf("((%s*)((uintptr_t)(%s)))->%s", typ, obj, field), v)
	}
	ctype := cTypeForWidth(v.Width)
	if v.CType != "" {
		ctype = v.CType
	}
	base := r.addressBase(v.Object, obj)
	if v.HasOffset && v.Offset != 0 {
		return r.withFieldComment(fmt.Sprintf("*(%s*)(%s + 0x%x)", ctype, base, v.Offset), v)
	}
	if v.Disp < 0 {
		return r.withFieldComment(fmt.Sprintf("*(%s*)(%s - 0x%x)", ctype, base, uint64(-int64(v.Disp))), v)
	}
	return fmt.Sprintf("*(%s*)(%s)", ctype, base)
}

// withFieldComment appends the human-readable IL2CPP field name when the
// offset dump can resolve the displacement. Zero-offset accesses are the
// IL2CPP object header/vtable pointer, not fields, so they stay
// unannotated.
func (r *cRenderer) withFieldComment(expr string, v *ir.FieldAccess) string {
	if r.offsets == nil || !r.offsetComments || !v.HasOffset || v.Offset == 0 {
		return expr
	}
	// A non-zero access through a zero-offset load is a vtable method
	// slot, not an IL2CPP object field; offset dumps describe object
	// layouts, so a field comment there would be misleading.
	if isVTableSlotAccess(v) {
		return expr
	}
	var owner, name string
	candidates := 0
	if v.TypeName != "" && v.FieldName != "" {
		owner, name = v.TypeName, v.FieldName
	} else if v.TypeName != "" {
		if f, ok := r.offsets.FieldAtOffset(v.TypeName, v.Offset); ok {
			owner, name = f.Owner, f.Name
		}
	}
	if name == "" {
		candidates = r.offsets.FieldCountAtOffset(v.Offset)
		if f, ok := r.offsets.FieldAtOffsetAny(v.Offset, v.Width); ok {
			owner, name = f.Owner, f.Name
		}
	}
	if name == "" {
		return expr
	}
	comment := owner + "::" + name
	if owner == "" {
		comment = name
	}
	if candidates > 1 {
		comment += fmt.Sprintf(" (best match, %d candidates)", candidates)
	}
	return expr + " /* " + comment + " */"
}

// isVTableSlotAccess reports whether v is a method-slot load through a
// vtable pointer, i.e. a non-zero displacement from a zero-offset load.
func isVTableSlotAccess(v *ir.FieldAccess) bool {
	inner, ok := v.Object.(*ir.FieldAccess)
	return ok && inner.HasOffset && inner.Offset == 0 && inner.Width == 8
}

func isComparisonOp(op string) bool {
	switch op {
	case "==", "!=", "<", "<=", ">", ">=":
		return true
	}
	return false
}

// compareOperand renders a direct comparison operand. Only here do
// printable ASCII values become character literals; arithmetic operands
// such as the 32 in "(w8 | 32) == 120" keep their numeric spelling.
func (r *cRenderer) compareOperand(e ir.Expr) string {
	if lit, ok := e.(*ir.IntLit); ok && r.charConstants && lit.Value >= 32 && lit.Value <= 126 {
		return fmt.Sprintf("'%s' /* 0x%x */", escapeCChar(rune(lit.Value)), lit.Value)
	}
	return r.expr(e)
}

func (r *cRenderer) binary(v *ir.BinaryExpr) string {
	op := v.Op
	if op == ">>>" {
		op = ">>"
	}
	if op == "?" {
		// condOpFromMnemonic's fallback for an unrecognized branch
		// condition. The IR has no dedicated node for it, so render a
		// conservative comparison that keeps both operands and is valid C.
		op = "!="
	}
	if op == "instanceof" || op == "" {
		return "0"
	}
	operand := r.expr
	if isComparisonOp(v.Op) {
		operand = r.compareOperand
	}
	left := operand(v.Left)
	right := operand(v.Right)
	switch v.Left.(type) {
	case *ir.BinaryExpr, *ir.TernaryExpr:
		left = "(" + left + ")"
	}
	switch v.Right.(type) {
	case *ir.BinaryExpr, *ir.TernaryExpr:
		right = "(" + right + ")"
	}
	return left + " " + op + " " + right
}

func (r *cRenderer) expr(e ir.Expr) string {
	if e == nil {
		return "0"
	}
	switch v := e.(type) {
	case *ir.IntLit:
		return strconv.FormatInt(v.Value, 10)
	case *ir.LongLit:
		return fmt.Sprintf("%dLL", v.Value)
	case *ir.FloatLit:
		return cFloatLit(float64(v.Value), 32)
	case *ir.DoubleLit:
		return cFloatLit(v.Value, 64)
	case *ir.StringLit:
		// A register/local is integer-typed, so a bare string literal
		// is not assignable to it. The address of the literal is the
		// useful pseudo-C value anyway.
		return "((uintptr_t)" + quoteCString(v.Value) + ")"
	case *ir.BoolLit:
		if v.Value {
			return "1"
		}
		return "0"
	case *ir.NullLit:
		return "0"
	case *ir.AddrLit:
		return r.addrExpr(v)
	case *ir.LocalVar:
		return r.useVar(v.Name)
	case *ir.FieldAccess:
		return r.fieldAccess(v)
	case *ir.BinaryExpr:
		return r.binary(v)
	case *ir.UnaryExpr:
		operand := r.expr(v.Expr)
		switch v.Expr.(type) {
		case *ir.BinaryExpr, *ir.TernaryExpr:
			operand = "(" + operand + ")"
		}
		return v.Op + operand
	case *ir.TernaryExpr:
		return r.exprParen(v.Cond) + " ? " + r.exprParen(v.TrueExpr) + " : " + r.exprParen(v.FalseExpr)
	case *ir.CastExpr:
		return "(" + cTypeName(v.Type) + ")" + r.exprParen(v.Expr)
	case *ir.MethodCall:
		args := make([]ir.Expr, 0, len(v.Args)+1)
		if v.Object != nil {
			args = append(args, v.Object)
		}
		args = append(args, v.Args...)
		fn := r.callName(v.Name)
		return fn + "(" + r.callArgs(fn, args) + ")"
	case *ir.StaticMethodCall:
		if v.Method == "DS_TARGET" && len(v.Args) > 0 {
			r.rawAddrs++
			target := r.expr(v.Args[0])
			r.rawAddrs--
			rest := make([]string, 0, len(v.Args)-1)
			for _, a := range v.Args[1:] {
				rest = append(rest, r.expr(a))
			}
			parts := append([]string{target}, rest...)
			return r.callName(v.Method) + "(" + strings.Join(parts, ", ") + ")"
		}
		if v.Method == "CALL_VTABLE" && len(v.Args) >= 2 {
			off := "0x0"
			switch o := v.Args[1].(type) {
			case *ir.IntLit:
				off = fmt.Sprintf("0x%x", uint64(o.Value))
			case *ir.AddrLit:
				off = fmt.Sprintf("0x%x", o.Value)
			default:
				off = r.expr(v.Args[1])
			}
			parts := []string{r.expr(v.Args[0]), off}
			for _, a := range v.Args[2:] {
				parts = append(parts, r.expr(a))
			}
			return "CALL_VTABLE(" + strings.Join(parts, ", ") + ")"
		}
		name := v.Method
		if v.Class != "" && v.Class != "." {
			name = v.Class + "_" + v.Method
		}
		fn := r.callName(name)
		return fn + "(" + r.callArgs(fn, v.Args) + ")"
	case *ir.IndirectCall:
		return "((uint64_t (*)())(" + r.expr(v.Callee) + "))(" + r.exprList(v.Args) + ")"
	case *ir.ArrayAccess:
		if lv, ok := v.Array.(*ir.LocalVar); ok && v.Width == 8 {
			if lv.Name == dsOutlinedCtx {
				return dsOutlinedCtx + "[" + r.expr(v.Index) + "]"
			}
			if lv.Name == dsOutlinedGPR {
				return dsOutlinedGPR + "[" + r.expr(v.Index) + "]"
			}
			if lv.Name == dsOutlinedVec {
				return dsOutlinedVec + "[" + r.expr(v.Index) + "]"
			}
		}
		ctype := cTypeForWidth(v.Width)
		if v.CType != "" {
			ctype = v.CType
		}
		return "((" + ctype + "*)((uintptr_t)(" + r.expr(v.Array) + ")))[" + r.expr(v.Index) + "]"
	case *ir.ThisExpr:
		return r.useVar("this")
	case *ir.SuperExpr:
		return r.useVar("super")
	case *ir.ClassType:
		return "0"
	case *ir.NewExpr, *ir.NewArrayExpr, *ir.ArrayInitExpr, *ir.MethodRefExpr, *ir.LambdaExpr, *ir.ClassLiteral:
		return "((uintptr_t)0)"
	default:
		return "0"
	}
}

func cFloatLit(v float64, bits int) string {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return "0.0"
	}
	s := strconv.FormatFloat(v, 'g', -1, bits)
	// A C floating constant needs a decimal point or exponent; "1f"
	// is an invalid integer suffix rather than a float literal.
	if !strings.ContainsAny(s, ".eE") {
		s += ".0"
	}
	if bits == 32 {
		return s + "f"
	}
	return s
}

// escapeCChar renders one printable ASCII rune as a C character
// literal body. Only the quote and backslash need escaping in the
// 32..126 range.
func escapeCChar(r rune) string {
	switch r {
	case '\'':
		return `\'`
	case '\\':
		return `\\`
	default:
		return string(r)
	}
}

func quoteCString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		default:
			if r < 0x20 || r == 0x7f {
				// Octal, not \uXXXX: C universal character names
				// cannot denote most control characters.
				fmt.Fprintf(&b, `\%03o`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

func cPrimitiveType(name string) string {
	switch name {
	case "byte":
		return "uint8_t"
	case "sbyte":
		return "int8_t"
	case "char":
		return "uint16_t"
	case "short":
		return "int16_t"
	case "ushort":
		return "uint16_t"
	case "int":
		return "int32_t"
	case "uint":
		return "uint32_t"
	case "long":
		return "int64_t"
	case "ulong":
		return "uint64_t"
	case "float":
		return "float"
	case "double":
		return "double"
	case "bool", "boolean":
		return "uint8_t"
	case "void":
		return "void"
	default:
		return safeCIdent(name)
	}
}

func cTypeName(t ir.Type) string {
	switch v := t.(type) {
	case nil:
		return "uint64_t"
	case *ir.PrimitiveType:
		return cPrimitiveType(v.Name)
	case *ir.ClassType:
		name := v.Name
		stars := ""
		for strings.HasSuffix(name, "*") {
			stars += "*"
			name = strings.TrimSuffix(name, "*")
		}
		return safeCIdent(name) + stars
	case *ir.ArrayType:
		return cTypeName(v.Elem) + "*"
	case *ir.TypeVarRef:
		return safeCIdent(v.Name)
	default:
		return "uint64_t"
	}
}

// WriteCFileInclude writes the short per-function prologue used by split
// output when the shared preamble lives in ds_prelude.h.
func WriteCFileInclude(w io.Writer, sourceName, header string) {
	sourceName = strings.ReplaceAll(sourceName, "*/", "* /")
	header = strings.ReplaceAll(header, `"`, "")
	fmt.Fprintf(w, "/*\n * DeStruct pseudo-C output for %s.\n * Split mode: the shared declarations live in %s.\n */\n", sourceName, header)
	fmt.Fprintf(w, "#include \"%s\"\n\n", header)
}

// usesLocalVar reports whether name appears as a LocalVar anywhere in the
// statement tree. It is only used to decide whether sp needs real stack
// storage in the C output.
func usesLocalVar(stmts []ir.Stmt, name string) bool {
	for _, s := range stmts {
		if stmtUsesLocalVar(s, name) {
			return true
		}
	}
	return false
}

func stmtUsesLocalVar(s ir.Stmt, name string) bool {
	switch v := s.(type) {
	case *ir.IfStmt:
		return exprUsesLocalVar(v.Cond, name) || blockUsesLocalVar(v.Then, name) || blockUsesLocalVar(v.Else, name)
	case *ir.WhileStmt:
		return exprUsesLocalVar(v.Cond, name) || blockUsesLocalVar(v.Body, name)
	case *ir.DoWhileStmt:
		return exprUsesLocalVar(v.Cond, name) || blockUsesLocalVar(v.Body, name)
	case *ir.ForStmt:
		return stmtUsesLocalVar(v.Init, name) || exprUsesLocalVar(v.Cond, name) ||
			stmtUsesLocalVar(v.Post, name) || blockUsesLocalVar(v.Body, name)
	case *ir.SwitchStmt:
		if exprUsesLocalVar(v.Target, name) {
			return true
		}
		for _, c := range v.Cases {
			if c != nil && blockUsesLocalVar(c.Body, name) {
				return true
			}
		}
		return blockUsesLocalVar(v.Default, name)
	case *ir.TryStmt:
		if blockUsesLocalVar(v.Body, name) || blockUsesLocalVar(v.Finally, name) {
			return true
		}
		for _, c := range v.Catches {
			if c != nil && blockUsesLocalVar(c.Body, name) {
				return true
			}
		}
		return false
	case *ir.AssignStmt:
		return exprUsesLocalVar(v.Target, name) || exprUsesLocalVar(v.Value, name)
	case *ir.ReturnStmt:
		return exprUsesLocalVar(v.Value, name)
	case *ir.ExprStmt:
		return exprUsesLocalVar(v.Expr, name)
	case *ir.VarDeclStmt:
		return v.Name == name || exprUsesLocalVar(v.Init, name)
	case *ir.BlockStmt:
		return blockUsesLocalVar(v.Block, name)
	case *ir.ThrowStmt:
		return exprUsesLocalVar(v.Value, name)
	}
	return false
}

func blockUsesLocalVar(b *ir.Block, name string) bool {
	if b == nil {
		return false
	}
	return usesLocalVar(b.Statements, name)
}

func exprUsesLocalVar(e ir.Expr, name string) bool {
	if e == nil {
		return false
	}
	switch v := e.(type) {
	case *ir.LocalVar:
		return v.Name == name
	case *ir.BinaryExpr:
		return exprUsesLocalVar(v.Left, name) || exprUsesLocalVar(v.Right, name)
	case *ir.UnaryExpr:
		return exprUsesLocalVar(v.Expr, name)
	case *ir.TernaryExpr:
		return exprUsesLocalVar(v.Cond, name) || exprUsesLocalVar(v.TrueExpr, name) || exprUsesLocalVar(v.FalseExpr, name)
	case *ir.CastExpr:
		return exprUsesLocalVar(v.Expr, name)
	case *ir.FieldAccess:
		return exprUsesLocalVar(v.Object, name)
	case *ir.ArrayAccess:
		return exprUsesLocalVar(v.Array, name) || exprUsesLocalVar(v.Index, name)
	case *ir.MethodCall:
		if exprUsesLocalVar(v.Object, name) {
			return true
		}
		return exprListUsesLocalVar(v.Args, name)
	case *ir.StaticMethodCall:
		return exprListUsesLocalVar(v.Args, name)
	case *ir.IndirectCall:
		return exprUsesLocalVar(v.Callee, name) || exprListUsesLocalVar(v.Args, name)
	case *ir.NewExpr:
		return exprListUsesLocalVar(v.Args, name)
	case *ir.NewArrayExpr:
		return exprUsesLocalVar(v.Size, name)
	case *ir.ArrayInitExpr:
		return exprListUsesLocalVar(v.Elems, name)
	}
	return false
}

func exprListUsesLocalVar(list []ir.Expr, name string) bool {
	for _, e := range list {
		if exprUsesLocalVar(e, name) {
			return true
		}
	}
	return false
}

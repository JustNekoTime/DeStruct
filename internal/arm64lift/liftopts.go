package arm64lift

// liftopts.go collects the optional inputs the ARM64 lifter accepts on
// top of its original (instructions, resolver, ...) entry points. The
// zero LiftOptions reproduces the original behavior exactly, so the
// legacy LiftFunction / LiftFunctionWithData wrappers stay bit-for-bit
// compatible with every existing caller.

// MetadataProvider supplies IL2CPP managed-metadata facts the lifter
// can't recover from machine code alone: which managed method a lifted
// function implements (and therefore its declaring type and parameter
// names), and which field of a known type lives at a given byte
// offset. It is deliberately a tiny consumer-side interface - the
// dumper that produces the data lives in a separate project; a caller
// adapts its output to these two lookups.
type MetadataProvider interface {
	// MethodAtRVA maps a function's entry address to its declaring
	// class (full dump name), parameter names (without the implicit
	// `this`) and static-ness. ok is false for addresses that aren't
	// managed method entries.
	MethodAtRVA(rva uint64) (typeName string, params []string, isStatic bool, ok bool)

	// FieldAtOffset returns the name and type of the field of typeName
	// (or of a base class, when the implementing provider can walk
	// one) whose byte offset from the object base is offset - the same
	// number an IL2CPP `ldr xN, [xM, #off]` carries.
	FieldAtOffset(typeName string, offset uint64) (fieldName, fieldType string, ok bool)
}

// DebugInfo supplies source-level names for frame-relative locals from
// DWARF. It is optional: a nil provider keeps the synthetic local_N
// naming.
type DebugInfo interface {
	// LocalAt maps a DW_AT_frame_base-relative offset (DW_OP_fbreg) to
	// a local's source name and C type.
	LocalAt(frameOffset int64) (name, ctype string, ok bool)
}

// LiftOptions configures LiftFunctionWithOptions. All fields default to
// the original lifter behavior.
type LiftOptions struct {
	// Simplify runs CFG simplification before structural lifting (the
	// --simplify-cfg pipeline option); LiftFunctionWithData already
	// passes this explicitly.
	Simplify bool

	// RegsAsVars renames the placeholder variables the lifter emits for
	// registers it never assigned (the `xN` in `x9.field_952`) into a
	// stable per-register variable name: AAPCS64 argument registers
	// x0-x7/w0-w7 become arg0..arg7 (unless a real parameter name was
	// supplied), every other integer register becomes var_N, and SIMD
	// registers (q/d/s/h/b0-31) become fvar_N from a separate counter,
	// so float state never mixes with integer state. Each physical
	// register keeps one name for the whole function, regardless of how
	// many times it is overwritten.
	RegsAsVars bool

	// Metadata, when non-nil, binds the lifted function's entry address
	// to its managed method (seeding real parameter names and the
	// declaring type of `this`) and resolves field accesses on `this`
	// to their IL2CPP field names.
	Metadata MetadataProvider

	// Debug, when non-nil, supplies DWARF source names/types for
	// frame-relative locals.
	Debug DebugInfo

	// LocalTypes is filled during lifting with the C type of every
	// local recovered from Debug; the renderer consumes it to declare
	// locals with their real types instead of the default int64_t.
	LocalTypes map[string]string

	// ReturnType is the DWARF return type. When it is "float"/"double"
	// liftRet returns s0/d0 directly instead of bitcasting them into
	// the generic uint64_t result.
	ReturnType string

	// CodeContains reports whether an address falls inside an executable
	// section of the input image. liftTailCall uses it to distinguish an
	// unresolved cross-function tail call (e.g. a context-restore
	// trampoline with no unwind entry) from an intra-function branch
	// target the lifter failed to model. nil keeps the old behavior of
	// ignoring unresolved tail calls.
	CodeContains func(uint64) bool

	// KnownFunction reports whether an address is a separately decompiled
	// function entry. liftCall uses it to avoid inlining a real function
	// that happens to lie inside this lift's instruction range.
	KnownFunction func(uint64) bool

	// CondMiss, when non-nil, is called with the condition operator and
	// instruction address each time a select/branch condition cannot be
	// reconstructed (no live comparison snapshot). Diagnostics only.
	CondMiss func(op string, addr uint64)

	// OutlinedContextRegs, when non-empty, marks this function as an
	// outlined entry that inherits these callee-saved registers from its
	// dispatcher. The lifter loads them from ds_outlined_ctx before the
	// body so the generated C no longer treats them as zero.
	OutlinedContextRegs []string

	// OutlinedGPR lists caller-saved x1..x18 registers inherited by a
	// full register-save helper. The lifter loads them from ds_outlined_gpr.
	OutlinedGPR []string

	// OutlinedVec lists double-precision SIMD registers inherited from
	// the dispatcher. The lifter loads them from ds_outlined_vec.
	OutlinedVec []string

	// OutlinedLink marks an outlined entry that saves x30; the lifter
	// loads the real return address via DS_RETURN_ADDRESS().
	OutlinedLink bool

	// OutlinedStack marks this function as an outlined entry that also
	// inherits its dispatcher's stack frame. sp/x29 are loaded from the
	// shared ds_outlined_stack block.
	OutlinedStack bool

	// OutlinedContextTargets maps each outlined entry to the caller state
	// it inherits. Callers use it to save registers and/or the stack
	// pointer immediately before a direct or jump-table call to that
	// entry.
	OutlinedContextTargets map[uint64]OutlinedContext
}

package main

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"strings"
)

// byRef passes the spec's ByRef types, large arrays, by pointer. Upstream passes
// them by value,
//
//	func samplePolyCBD(s []byte, b byte) ringElement { ...; var f ringElement; ...; return f }
//	func ntt(f ringElement) nttElement { ...; return nttElement(f) }
//	func polyAdd[T ~[n]fieldElement](a, b T) (s T) { for i := range s { s[i] = ... } }
//	s[i] = ntt(samplePolyCBD(σ, N))
//	v := polyAdd(e1[i], μ)
//
// which TinyGo copies at every call and inlines with the copies. The rule yields
//
//	func samplePolyCBD(f *ringElement, s []byte, b byte) *ringElement { ...; ...; return f }
//	func ntt(f *ringElement) *nttElement { ...; return (*nttElement)(f) }
//	func polyAdd[T ~[n]fieldElement](s, a, b *T) *T { for i := range *s { (*s)[i] = ... } }
//	ntt(samplePolyCBD((*ringElement)(&s[i]), σ, N))
//	var v ringElement
//	polyAdd(&v, &e1[i], &μ)
//
// Parameters become pointers. A function may write only a parameter it returns,
// possibly converted: it works in place and consumes its argument, which must be
// dead after the call. Any other result becomes an out parameter, the variable
// the function returns or its named result. It is not zeroed: the function must
// set every element. Functions return the out pointer so that calls still nest;
// a nested call writes into a variable declared before the statement, an
// assignment or definition into its left hand side. An out parameter may alias
// an argument only if the function is elementwise. A destination or argument
// already a pointer to a ByRef type is used as is, so a patch can move a value
// into a slot by changing its declaration alone: `v := &e1[1]`.
//
// Checks are syntactic and conservative: what the rule cannot show safe is an
// error, to be patched.
func (ts *typedState) byRef(ps *pkgState, jobs []*fileJob) error {
	if len(ps.spec.ByRef) == 0 {
		return nil
	}
	b := &byRefState{
		fset:    token.NewFileSet(),
		targets: map[types.Type]bool{},
		funcs:   map[*types.Func]*byRefFunc{},
		ptrs:    map[types.Object]bool{},
		parent:  map[ast.Node]ast.Node{},
		done:    map[*ast.CallExpr]bool{},
		info: &types.Info{
			Types:      map[ast.Expr]types.TypeAndValue{},
			Defs:       map[*ast.Ident]types.Object{},
			Uses:       map[*ast.Ident]types.Object{},
			Selections: map[*ast.SelectorExpr]*types.Selection{},
		},
	}
	// Internal tests are checked too: they call the helpers. Errors are tolerated,
	// i.e. imports of test support, as long as the uses resolve.
	var files []*ast.File
	byJob := map[*fileJob]*ast.File{}
	for _, job := range jobs {
		f, err := parser.ParseFile(b.fset, job.name, job.src, parser.ParseComments)
		if err != nil {
			return err
		}
		if job.isTest && f.Name.Name != ps.pkgName {
			continue
		}
		files = append(files, f)
		byJob[job] = f
		var stack []ast.Node
		ast.Inspect(f, func(n ast.Node) bool {
			if n == nil {
				stack = stack[:len(stack)-1]
				return false
			}
			if len(stack) > 0 {
				b.parent[n] = stack[len(stack)-1]
			}
			stack = append(stack, n)
			return true
		})
	}
	conf := types.Config{Importer: ts, Error: func(error) {}}
	b.pkg, _ = conf.Check(modulePath+"/"+ps.spec.dir(), b.fset, files, b.info)
	for _, name := range ps.spec.ByRef {
		tn, ok := b.pkg.Scope().Lookup(name).(*types.TypeName)
		if !ok {
			return fmt.Errorf("ByRef %s: no such type", name)
		}
		if _, ok := tn.Type().Underlying().(*types.Array); !ok {
			return fmt.Errorf("ByRef %s: not an array", name)
		}
		b.targets[tn.Type()] = true
	}

	// Find the functions first, then what their results are, then check their
	// parameters, as each step looks at the calls of others.
	var fds []*ast.FuncDecl
	srcOf := map[*ast.FuncDecl]*fileJob{}
	for _, job := range jobs {
		f := byJob[job]
		if f == nil || job.isTest {
			continue
		}
		for _, d := range f.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok && fd.Body != nil {
				fds = append(fds, fd)
				srcOf[fd] = job
			}
		}
	}
	for _, fd := range fds {
		if fn, ok := b.info.Defs[fd.Name].(*types.Func); ok {
			b.register(fd, fn)
		}
	}
	for _, step := range []func(*byRefFunc) error{b.classify, b.checkParams} {
		for _, fd := range fds {
			fn, _ := b.info.Defs[fd.Name].(*types.Func)
			if bf := b.funcs[fn]; bf != nil {
				b.job = srcOf[fd]
				if err := step(bf); err != nil {
					return fmt.Errorf("%s: ByRef: %w", b.fset.Position(fd.Pos()), err)
				}
			}
		}
	}
	// Name the out parameter of a function returning another's result after the other's.
	for changed := true; changed; {
		changed = false
		for _, bf := range b.funcs {
			if bf.result < 0 || bf.inPlace >= 0 || bf.out != "" {
				continue
			}
			if c, ok := ast.Unparen(bf.rets[0].Results[bf.result]).(*ast.CallExpr); ok {
				if cf := b.funcs[b.callee(c)]; cf != nil && cf.out != "" {
					bf.out, changed = cf.out, true
				}
			}
		}
	}
	for _, bf := range b.funcs {
		if bf.result >= 0 && bf.inPlace < 0 && bf.out == "" {
			bf.out = "out"
		}
		if bf.out != "" && paramNamed(bf.fd, bf.out) {
			return fmt.Errorf("%s: ByRef: out parameter %s taken", b.fset.Position(bf.fd.Pos()), bf.out)
		}
	}

	for _, job := range jobs {
		f := byJob[job]
		if f == nil {
			continue
		}
		b.job, b.edits = job, nil
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			if bf := b.funcs[b.info.Defs[fd.Name].(*types.Func)]; bf != nil {
				b.declEdits(fd, bf)
			}
			b.used = map[string]bool{}
			ast.Inspect(fd, func(n ast.Node) bool {
				if id, ok := n.(*ast.Ident); ok {
					b.used[id.Name] = true
				}
				return true
			})
			var encl *byRefFunc
			if fn, _ := b.info.Defs[fd.Name].(*types.Func); fn != nil {
				encl = b.funcs[fn]
			}
			b.calls(fd.Body, encl)
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				if lit, ok := n.(*ast.FuncLit); ok {
					b.calls(lit.Body, nil)
				}
				return true
			})
		}
		b.uses(f)
		if b.err != nil {
			return fmt.Errorf("ByRef: %w", b.err)
		}
		src, err := applyEdits(job.src, b.edits)
		if err != nil {
			return fmt.Errorf("%s: ByRef: %w", job.name, err)
		}
		job.src = src
	}
	return nil
}

// byRefFunc is a function taking or returning a ByRef type.
type byRefFunc struct {
	fd          *ast.FuncDecl
	sig         *types.Signature
	params      map[int]bool // ByRef parameters, by index.
	result      int          // Index of the ByRef result, or -1.
	inPlace     int          // Index of the parameter returned, or -1.
	out         string       // Out parameter name, if the result is not in place.
	outDecl     ast.Stmt     // `var out T` of the out variable, removed.
	elementwise bool         // Only element i of each ByRef variable in a loop over i.
	rets        []*ast.ReturnStmt
}

type byRefState struct {
	fset    *token.FileSet
	info    *types.Info
	pkg     *types.Package
	targets map[types.Type]bool
	funcs   map[*types.Func]*byRefFunc
	ptrs    map[types.Object]bool // Variables that become pointers.
	parent  map[ast.Node]ast.Node
	done    map[*ast.CallExpr]bool
	job     *fileJob
	edits   []edit
	used    map[string]bool // Names in the function, for temporaries.
	err     error
}

// dest is where a call writes its result: ptr points at lval, of type typ.
type dest struct {
	ptr, lval string
	typ       types.Type
	root      types.Object // Variable lval belongs to, for the alias check.
}

func (b *byRefState) isByRef(t types.Type) bool {
	if b.targets[t] {
		return true
	}
	tp, ok := t.(*types.TypeParam)
	if !ok {
		return false
	}
	// A type parameter constrained to ~A, A the underlying type of a target.
	iface, _ := tp.Constraint().Underlying().(*types.Interface)
	if iface == nil || iface.NumEmbeddeds() != 1 {
		return false
	}
	u, ok := iface.EmbeddedType(0).(*types.Union)
	if !ok || u.Len() != 1 {
		return false
	}
	for t := range b.targets {
		if types.Identical(u.Term(0).Type().Underlying(), t.Underlying()) {
			return true
		}
	}
	return false
}

// isPtr reports whether e is already a pointer to a ByRef type.
func (b *byRefState) isPtr(e ast.Expr) bool {
	if id, ok := e.(*ast.Ident); ok && b.ptrs[b.info.Uses[id]] {
		return true
	}
	p, ok := b.info.TypeOf(e).(*types.Pointer)
	return ok && b.isByRef(p.Elem())
}

func (b *byRefState) off(p token.Pos) int { return b.fset.Position(p).Offset }
func (b *byRefState) text(n ast.Node) string {
	return string(b.job.src[b.off(n.Pos()):b.off(n.End())])
}
func (b *byRefState) norm(n ast.Node) string { return strings.Join(strings.Fields(b.text(n)), "") }
func (b *byRefState) insert(p token.Pos, s string) {
	b.edits = append(b.edits, edit{start: b.off(p), end: b.off(p), text: s})
}
func (b *byRefState) replace(start, end token.Pos, s string) {
	b.edits = append(b.edits, edit{start: b.off(start), end: b.off(end), text: s})
}
func (b *byRefState) fail(n ast.Node, format string, args ...any) {
	if b.err == nil {
		b.err = fmt.Errorf("%s: %s", b.fset.Position(n.Pos()), fmt.Sprintf(format, args...))
	}
}

func (b *byRefState) typeString(t types.Type) string {
	return types.TypeString(t, func(p *types.Package) string {
		if p == b.pkg {
			return ""
		}
		return p.Name()
	})
}

// callee returns the function call calls, generic functions uninstantiated.
func (b *byRefState) callee(call *ast.CallExpr) *types.Func {
	fun := ast.Unparen(call.Fun)
	switch f := fun.(type) {
	case *ast.IndexExpr:
		fun = f.X
	case *ast.IndexListExpr:
		fun = f.X
	}
	var obj types.Object
	switch f := fun.(type) {
	case *ast.Ident:
		obj = b.info.Uses[f]
	case *ast.SelectorExpr:
		obj = b.info.Uses[f.Sel]
	}
	if fn, ok := obj.(*types.Func); ok {
		return fn.Origin()
	}
	return nil
}

// rootObj returns the variable at the root of x, x.f, x[i] or *x.
func (b *byRefState) rootObj(e ast.Expr) types.Object {
	for {
		switch x := ast.Unparen(e).(type) {
		case *ast.Ident:
			return b.info.Uses[x]
		case *ast.IndexExpr:
			e = x.X
		case *ast.SelectorExpr:
			e = x.X
		case *ast.StarExpr:
			e = x.X
		case *ast.SliceExpr:
			e = x.X
		default:
			return nil
		}
	}
}

// paramIndex returns the index of the parameter e names, through a conversion, or -1.
func (b *byRefState) paramIndex(sig *types.Signature, e ast.Expr) int {
	if c, ok := e.(*ast.CallExpr); ok && len(c.Args) == 1 && b.info.Types[c.Fun].IsType() {
		e = ast.Unparen(c.Args[0])
	}
	if id, ok := e.(*ast.Ident); ok {
		for i := 0; i < sig.Params().Len(); i++ {
			if b.info.Uses[id] == sig.Params().At(i) {
				return i
			}
		}
	}
	return -1
}

// register records fd if it takes or returns a ByRef type.
func (b *byRefState) register(fd *ast.FuncDecl, fn *types.Func) *byRefFunc {
	sig := fn.Type().(*types.Signature)
	bf := &byRefFunc{fd: fd, sig: sig, params: map[int]bool{}, result: -1, inPlace: -1}
	for i := 0; i < sig.Params().Len(); i++ {
		if b.isByRef(sig.Params().At(i).Type()) {
			bf.params[i] = true
		}
	}
	for i := 0; i < sig.Results().Len(); i++ {
		if b.isByRef(sig.Results().At(i).Type()) {
			if bf.result >= 0 {
				b.fail(fd, "two by reference results")
			}
			bf.result = i
		}
	}
	if len(bf.params) == 0 && bf.result < 0 {
		return nil
	}
	if sig.Variadic() && bf.params[sig.Params().Len()-1] {
		b.fail(fd, "variadic by reference parameter")
	}
	b.funcs[fn] = bf
	for i := range bf.params {
		b.ptrs[sig.Params().At(i)] = true
	}
	return bf
}

// classify tells whether the result of bf is in place or an out parameter.
func (b *byRefState) classify(bf *byRefFunc) error {
	fd, sig := bf.fd, bf.sig
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		if r, ok := n.(*ast.ReturnStmt); ok {
			bf.rets = append(bf.rets, r)
		}
		_, lit := n.(*ast.FuncLit)
		return !lit
	})
	var outObj types.Object
	if bf.result >= 0 {
		inPlace, other := -1, false
		for _, r := range bf.rets {
			if len(r.Results) == 0 {
				return errors.New("bare return")
			}
			e := ast.Unparen(r.Results[bf.result])
			if j := b.paramIndex(sig, e); j >= 0 && bf.params[j] && (inPlace < 0 || inPlace == j) {
				inPlace = j
				continue
			}
			other = true
			switch e := e.(type) {
			case *ast.CompositeLit:
				if len(e.Elts) > 0 {
					return fmt.Errorf("returns a literal %s", b.text(e))
				}
			case *ast.Ident:
				if outObj != nil && b.info.Uses[e] != outObj {
					return errors.New("returns two variables")
				}
				outObj = b.info.Uses[e]
			case *ast.CallExpr:
				if cf := b.funcs[b.callee(e)]; cf == nil || cf.result < 0 {
					return fmt.Errorf("returns %s", b.text(e))
				}
			default:
				return fmt.Errorf("returns %s", b.text(e))
			}
		}
		if inPlace >= 0 && other {
			return errors.New("returns a parameter and something else")
		}
		bf.inPlace = inPlace
		res := sig.Results().At(bf.result)
		if inPlace < 0 && res.Name() != "" {
			if outObj != nil && outObj != res {
				return errors.New("returns a variable other than its named result")
			}
			outObj, bf.out = res, res.Name()
		} else if outObj != nil {
			bf.out = outObj.Name()
			for _, s := range fd.Body.List {
				ds, ok := s.(*ast.DeclStmt)
				if !ok {
					continue
				}
				vs, ok := ds.Decl.(*ast.GenDecl).Specs[0].(*ast.ValueSpec)
				if ok && len(ds.Decl.(*ast.GenDecl).Specs) == 1 && len(vs.Names) == 1 && vs.Values == nil && b.info.Defs[vs.Names[0]] == outObj {
					bf.outDecl = ds
				}
			}
			if bf.outDecl == nil {
				return fmt.Errorf("%s is not a lone `var %s T` in the body", bf.out, bf.out)
			}
		}
		if outObj != nil {
			b.ptrs[outObj] = true
			bf.elementwise = b.elementwise(bf, outObj)
		}
	}
	return b.err
}

// checkParams fails if bf may write to a parameter it does not return.
func (b *byRefState) checkParams(bf *byRefFunc) error {
	for j := range bf.params {
		if j == bf.inPlace {
			continue
		}
		if n := b.mutation(bf.fd.Body, bf.sig.Params().At(j)); n != nil {
			return fmt.Errorf("%s writes to parameter %s at %s: return it, or patch", bf.fd.Name.Name, bf.sig.Params().At(j).Name(), b.fset.Position(n.Pos()))
		}
	}
	return nil
}

// mutation returns a node that may write to v, or nil.
func (b *byRefState) mutation(body *ast.BlockStmt, v types.Object) ast.Node {
	var found ast.Node
	ast.Inspect(body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.AssignStmt:
			for _, l := range n.Lhs {
				if b.rootObj(l) == v {
					found = l
				}
			}
		case *ast.IncDecStmt:
			if b.rootObj(n.X) == v {
				found = n
			}
		case *ast.UnaryExpr:
			if n.Op == token.AND && b.rootObj(n.X) == v {
				found = n
			}
		case *ast.SliceExpr: // Conservative: the slice may be written to.
			if b.rootObj(n.X) == v {
				found = n
			}
		case *ast.CallExpr:
			if cf := b.funcs[b.callee(n)]; cf != nil && cf.inPlace >= 0 && cf.inPlace < len(n.Args) && b.rootObj(n.Args[cf.inPlace]) == v {
				found = n
			}
		}
		return found == nil
	})
	return found
}

// elementwise reports whether the body of bf is a loop over its out variable that
// touches only element i of ByRef variables, so outputs may alias inputs.
func (b *byRefState) elementwise(bf *byRefFunc, out types.Object) bool {
	var loop *ast.RangeStmt
	for _, s := range bf.fd.Body.List {
		switch s := s.(type) {
		case *ast.ReturnStmt:
		case *ast.RangeStmt:
			if loop != nil {
				return false
			}
			loop = s
		default:
			if s != bf.outDecl {
				return false
			}
		}
	}
	if loop == nil || loop.Value != nil || b.rootObj(loop.X) != out {
		return false
	}
	key, _ := loop.Key.(*ast.Ident)
	if key == nil {
		return false
	}
	ok := true
	ast.Inspect(loop.Body, func(n ast.Node) bool {
		id, isID := n.(*ast.Ident)
		if !isID || !b.ptrs[b.info.Uses[id]] {
			return ok
		}
		ix, isIx := b.parent[id].(*ast.IndexExpr)
		if !isIx || ix.X != id {
			ok = false
		} else if k, isK := ix.Index.(*ast.Ident); !isK || b.info.Uses[k] != b.info.Defs[key] {
			ok = false
		}
		return ok
	})
	return ok
}

// declEdits rewrites the signature, out variable and returns of a ByRef function.
func (b *byRefState) declEdits(fd *ast.FuncDecl, bf *byRefFunc) {
	for _, fl := range fd.Type.Params.List {
		if b.isByRef(b.info.TypeOf(fl.Type)) {
			b.insert(fl.Type.Pos(), "*")
		}
	}
	if bf.result < 0 {
		return
	}
	var rf *ast.Field
	idx := 0
	for _, fl := range fd.Type.Results.List {
		n := max(len(fl.Names), 1)
		if bf.result < idx+n {
			rf = fl
			break
		}
		idx += n
	}
	typ := b.text(rf.Type)
	switch {
	case bf.inPlace >= 0 || len(rf.Names) == 0:
		b.insert(rf.Type.Pos(), "*")
	case len(fd.Type.Results.List) == 1 && len(rf.Names) == 1:
		b.replace(fd.Type.Results.Pos(), fd.Type.Results.End(), "*"+typ)
	default:
		b.fail(fd, "named results")
		return
	}
	for _, r := range bf.rets {
		switch e := ast.Unparen(r.Results[bf.result]).(type) {
		case *ast.CompositeLit:
			b.replace(e.Pos(), e.End(), "nil")
		case *ast.CallExpr:
			if bf.inPlace >= 0 && b.info.Types[e.Fun].IsType() {
				b.replace(e.Fun.Pos(), e.Fun.End(), "(*"+b.text(e.Fun)+")")
			}
		}
	}
	if bf.inPlace >= 0 {
		return
	}
	params := fd.Type.Params
	if len(params.List) > 0 && len(params.List[0].Names) > 0 && b.text(params.List[0].Type) == typ {
		b.insert(params.List[0].Names[0].Pos(), bf.out+", ")
	} else {
		sep := ""
		if len(params.List) > 0 {
			sep = ", "
		}
		b.insert(params.Opening+1, bf.out+" *"+typ+sep)
	}
	if bf.outDecl != nil {
		start, end := b.off(bf.outDecl.Pos()), b.off(bf.outDecl.End())
		src := b.job.src
		ls := strings.LastIndexByte(string(src[:start]), '\n') + 1
		if strings.TrimSpace(string(src[ls:start])) == "" {
			start = ls
		}
		if end < len(src) && src[end] == '\n' {
			end++
		}
		b.edits = append(b.edits, edit{start: start, end: end})
	}
}

// uses dereferences variables become pointers where a pointer will not do.
func (b *byRefState) uses(f *ast.File) {
	ast.Inspect(f, func(n ast.Node) bool {
		id, ok := n.(*ast.Ident)
		if !ok || !b.ptrs[b.info.Uses[id]] {
			return true
		}
		_, generic := b.info.Uses[id].Type().(*types.TypeParam)
		wrap := func() { b.replace(id.Pos(), id.End(), "(*"+id.Name+")") }
		switch p := b.parent[id].(type) {
		case *ast.IndexExpr, *ast.SliceExpr, *ast.RangeStmt:
			// Pointers to arrays index, slice and range like arrays; type parameters do not.
			if generic {
				wrap()
			}
		case *ast.ReturnStmt:
		case *ast.CallExpr:
			if fn, ok := b.info.Uses[identOf(p.Fun)].(*types.Builtin); ok && (fn.Name() == "len" || fn.Name() == "cap") {
				if generic {
					wrap()
				}
				break
			}
			if b.info.Types[p.Fun].IsType() {
				if _, ret := b.parent[p].(*ast.ReturnStmt); ret {
					break // In place result, converted with the signature.
				}
				wrap()
				break
			}
			if cf := b.funcs[b.callee(p)]; cf != nil {
				for i, a := range p.Args {
					if a == id && cf.params[i] {
						return true
					}
				}
			}
			wrap()
		default:
			wrap()
		}
		return true
	})
}

func identOf(e ast.Expr) *ast.Ident {
	id, _ := ast.Unparen(e).(*ast.Ident)
	return id
}

// calls rewrites the calls of ByRef functions in body.
func (b *byRefState) calls(body *ast.BlockStmt, encl *byRefFunc) {
	forEachStmtNode(body, func(n ast.Node, stmt ast.Stmt) {
		call, ok := n.(*ast.CallExpr)
		if !ok || b.done[call] {
			return
		}
		bf := b.funcs[b.callee(call)]
		if bf == nil {
			return
		}
		sig, _ := b.info.TypeOf(call.Fun).(*types.Signature)
		if sig == nil {
			b.fail(call, "untyped call %s", b.text(call))
			return
		}
		var d *dest
		deref := false
		switch p := b.parent[call].(type) {
		case *ast.AssignStmt:
			if bf.result < 0 {
				break
			}
			if p != stmt || len(p.Rhs) != 1 || (len(p.Lhs) != 1 && len(p.Lhs) != sig.Results().Len()) {
				b.fail(call, "assignment form")
				return
			}
			lhs := p.Lhs[0]
			if len(p.Lhs) > 1 {
				lhs = p.Lhs[bf.result]
			}
			rt := sig.Results().At(bf.result).Type()
			if len(p.Lhs) == 1 {
				b.replace(p.Pos(), call.Pos(), "")
			} else {
				b.replace(lhs.Pos(), lhs.End(), "_")
			}
			switch p.Tok {
			case token.DEFINE:
				name := b.text(lhs)
				b.insert(stmt.Pos(), "var "+name+" "+b.typeString(rt)+"\n")
				d = &dest{ptr: "&" + name, lval: name, typ: rt}
			case token.ASSIGN:
				d = &dest{ptr: b.addr(lhs), lval: b.norm(lhs), typ: b.info.TypeOf(lhs), root: b.rootObj(lhs)}
				if b.isPtr(ast.Unparen(lhs)) {
					d.typ = rt // Patched code assigning a value to a pointer.
				}
			default:
				b.fail(call, "assignment %s", p.Tok)
				return
			}
		case *ast.ReturnStmt:
			if bf.result < 0 {
				break
			}
			if encl != nil && encl.result >= 0 && encl.inPlace < 0 && p.Results[encl.result] == call {
				rt := encl.sig.Results().At(encl.result).Type()
				d = &dest{ptr: encl.out, lval: "*" + encl.out, typ: rt}
				break
			}
			deref = true
		case *ast.ExprStmt:
		default:
			deref = bf.result >= 0
		}
		if deref {
			b.insert(call.Pos(), "*")
		}
		b.call(call, d, body, stmt)
	})
}

// addr returns a pointer to lvalue e.
func (b *byRefState) addr(e ast.Expr) string {
	e = ast.Unparen(e)
	if s, ok := e.(*ast.StarExpr); ok {
		return b.text(s.X)
	}
	if b.isPtr(e) {
		return b.text(e)
	}
	return "&" + b.text(e)
}

func (b *byRefState) convert(d *dest, want types.Type) string {
	if types.Identical(d.typ, want) {
		return d.ptr
	}
	return "(*" + b.typeString(want) + ")(" + d.ptr + ")"
}

// effRoot returns the variable whose memory argument a is, or nil for a temporary.
func (b *byRefState) effRoot(a ast.Expr) types.Object {
	if c, ok := ast.Unparen(a).(*ast.CallExpr); ok {
		if cf := b.funcs[b.callee(c)]; cf != nil && cf.inPlace >= 0 {
			return b.effRoot(c.Args[cf.inPlace])
		}
		return nil
	}
	return b.rootObj(a)
}

// call rewrites call writing into d, or a temporary if nil, and its arguments.
func (b *byRefState) call(call *ast.CallExpr, d *dest, body ast.Node, stmt ast.Stmt) {
	b.done[call] = true
	bf := b.funcs[b.callee(call)]
	sig, _ := b.info.TypeOf(call.Fun).(*types.Signature)
	if sig == nil {
		b.fail(call, "untyped call %s", b.text(call))
		return
	}
	if d != nil && d.root != nil && !bf.elementwise {
		for i, a := range call.Args {
			if bf.params[i] && i != bf.inPlace && b.effRoot(a) == d.root {
				b.fail(call, "%s writes %s while reading it", b.text(call.Fun), d.lval)
			}
		}
	}
	if bf.result >= 0 && bf.inPlace < 0 {
		rt := sig.Results().At(bf.result).Type()
		var ptr string
		if d == nil {
			base := lowerFirst(b.callee(call).Name()) + "Arr"
			name := base
			for i := 2; b.used[name]; i++ {
				name = fmt.Sprintf("%s%d", base, i)
			}
			b.used[name] = true
			b.insert(stmt.Pos(), "var "+name+" "+b.typeString(rt)+"\n")
			ptr = "&" + name
		} else {
			ptr = b.convert(d, rt)
		}
		sep := ""
		if len(call.Args) > 0 {
			sep = ", "
		}
		b.insert(call.Lparen+1, ptr+sep)
	}
	for i, a := range call.Args {
		if !bf.params[i] {
			continue
		}
		if i == bf.inPlace {
			au := ast.Unparen(a)
			c, isCall := au.(*ast.CallExpr)
			if isCall && b.funcs[b.callee(c)] == nil {
				isCall = false
			}
			if d != nil {
				if isCall && b.funcs[b.callee(c)].result >= 0 {
					pt := sig.Params().At(i).Type()
					b.call(c, &dest{ptr: b.convert(d, pt), lval: d.lval, typ: pt, root: d.root}, body, stmt)
					continue
				}
				if b.norm(au) != d.lval {
					b.fail(a, "in place %s of %s stored to %s: patch", b.text(call.Fun), b.text(a), d.lval)
					return
				}
			} else if !isCall {
				b.dead(au, call, body)
			}
		}
		b.arg(a, body, stmt)
	}
}

// arg makes ByRef argument a a pointer.
func (b *byRefState) arg(a ast.Expr, body ast.Node, stmt ast.Stmt) {
	au := ast.Unparen(a)
	if c, ok := au.(*ast.CallExpr); ok {
		if cf := b.funcs[b.callee(c)]; cf != nil && cf.result >= 0 {
			b.call(c, nil, body, stmt) // Returns a pointer.
			return
		}
	}
	if s, ok := au.(*ast.StarExpr); ok {
		b.replace(s.Star, s.Star+1, "")
		return
	}
	if b.isPtr(au) {
		return
	}
	b.insert(a.Pos(), "&")
}

// dead reports an error unless the variable a is never read after call consumes it.
// Within a loop, a must be fresh each iteration or indexed by the loop's key.
func (b *byRefState) dead(a ast.Expr, call *ast.CallExpr, body ast.Node) {
	obj := b.rootObj(a)
	if obj == nil {
		b.fail(a, "cannot tell whether %s is dead after %s", b.text(a), b.text(call.Fun))
		return
	}
	var later ast.Node
	ast.Inspect(body, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && b.info.Uses[id] == obj && id.Pos() >= call.End() {
			later = id
		}
		return later == nil
	})
	if later != nil {
		b.fail(a, "%s consumes %s, used again at %s: patch", b.text(call.Fun), b.text(a), b.fset.Position(later.Pos()))
		return
	}
	for p := b.parent[call]; p != nil && p != body; p = b.parent[p] {
		var key types.Object
		var loopBody *ast.BlockStmt
		switch l := p.(type) {
		case *ast.RangeStmt:
			loopBody = l.Body
			if id, ok := l.Key.(*ast.Ident); ok {
				key = b.info.Defs[id]
			}
		case *ast.ForStmt:
			loopBody = l.Body
			if as, ok := l.Init.(*ast.AssignStmt); ok && len(as.Lhs) == 1 {
				if id, ok := as.Lhs[0].(*ast.Ident); ok {
					key = b.info.Defs[id]
				}
			}
		default:
			continue
		}
		if obj.Pos() >= p.Pos() && obj.Pos() < p.End() {
			return // Declared in the loop: fresh each iteration.
		}
		// Other uses in the loop must overwrite it, x = ... or *x = ..., before the call.
		killed := func(id *ast.Ident) bool {
			for _, s := range loopBody.List {
				if s.End() > call.Pos() {
					break
				}
				as, isAs := s.(*ast.AssignStmt)
				if !isAs || len(as.Lhs) != 1 {
					continue
				}
				l := ast.Unparen(as.Lhs[0])
				if st, isStar := l.(*ast.StarExpr); isStar {
					l = ast.Unparen(st.X)
				}
				if l == id {
					return true
				}
			}
			return false
		}
		ok, fresh := true, false
		ast.Inspect(loopBody, func(n ast.Node) bool {
			if id, isID := n.(*ast.Ident); isID && b.info.Uses[id] == obj && (id.Pos() < a.Pos() || id.Pos() >= a.End()) {
				fresh = true
				ok = ok && killed(id)
			}
			return ok
		})
		if ok && fresh {
			continue
		}
		ix, isIx := a.(*ast.IndexExpr)
		if ok && isIx && key != nil {
			if id, isID := ast.Unparen(ix.Index).(*ast.Ident); isID && b.info.Uses[id] == key {
				continue
			}
		}
		b.fail(a, "%s consumes %s, which the loop at %s reads again: patch", b.text(call.Fun), b.text(a), b.fset.Position(p.Pos()))
		return
	}
}

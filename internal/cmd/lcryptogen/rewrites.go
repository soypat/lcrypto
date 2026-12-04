package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"reflect"
	"sort"
	"strings"
)

// applyRewrites performs the spec's Rewrites on job, after the patches. A rewrite
// is "pattern -> replacement", two expressions in which single lowercase letter
// identifiers are wildcards, as for gofmt -r: each matching expression becomes the
// replacement with the wildcards' source text substituted.
func (ps *pkgState) applyRewrites(job *fileJob, hits []int) error {
	for i, r := range ps.spec.Rewrites {
		lhs, rhs, ok := strings.Cut(r, "->")
		if !ok {
			return fmt.Errorf("rewrite %q: want pattern -> replacement", r)
		}
		pat, err := parser.ParseExpr(strings.TrimSpace(lhs))
		if err != nil {
			return fmt.Errorf("rewrite %q: %w", r, err)
		}
		tmpl := strings.TrimSpace(rhs)
		repl, err := parser.ParseExpr(tmpl)
		if err != nil {
			return fmt.Errorf("rewrite %q: %w", r, err)
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, job.name, job.src, parser.ParseComments)
		if err != nil {
			return err
		}
		var edits []edit
		ast.Inspect(f, func(n ast.Node) bool {
			e, ok := n.(ast.Expr)
			if !ok {
				return true
			}
			m := map[string]reflect.Value{}
			if !match(m, reflect.ValueOf(pat), reflect.ValueOf(e)) {
				return true
			}
			off := func(p token.Pos) int { return fset.Position(p).Offset }
			var subs []edit // Into tmpl, whose positions start at 1.
			ast.Inspect(repl, func(n ast.Node) bool {
				if id, ok := n.(*ast.Ident); ok && isWildcard(id.Name) {
					v, bound := m[id.Name]
					if !bound {
						err = fmt.Errorf("rewrite %q: %s unbound", r, id.Name)
						return false
					}
					x := v.Interface().(ast.Expr)
					text := string(job.src[off(x.Pos()):off(x.End())])
					if _, ok := x.(*ast.BinaryExpr); ok {
						text = "(" + text + ")"
					}
					subs = append(subs, edit{start: int(id.Pos()) - 1, end: int(id.End()) - 1, text: text})
				}
				return true
			})
			sort.Slice(subs, func(i, j int) bool { return subs[i].start < subs[j].start })
			out, _ := applyEdits([]byte(tmpl), subs)
			edits = append(edits, edit{start: off(e.Pos()), end: off(e.End()), text: string(out)})
			hits[i]++
			return false
		})
		if err != nil {
			return err
		}
		if job.src, err = applyEdits(job.src, edits); err != nil {
			return fmt.Errorf("%s: rewrite %q: %w", job.name, r, err)
		}
	}
	return nil
}

func isWildcard(name string) bool { return len(name) == 1 && 'a' <= name[0] && name[0] <= 'z' }

var (
	identType     = reflect.TypeOf((*ast.Ident)(nil))
	objectPtrType = reflect.TypeOf((*ast.Object)(nil))
	positionType  = reflect.TypeOf(token.NoPos)
	callExprType  = reflect.TypeOf((*ast.CallExpr)(nil))
)

// match reports whether pattern matches val, recording wildcard bindings in m.
// It is gofmt's (cmd/gofmt/rewrite.go).
func match(m map[string]reflect.Value, pattern, val reflect.Value) bool {
	// Wildcard matches any expression. If it appears multiple times in the
	// pattern, it must match the same expression each time.
	if m != nil && pattern.IsValid() && pattern.Type() == identType {
		name := pattern.Interface().(*ast.Ident).Name
		if isWildcard(name) && val.IsValid() {
			if _, ok := val.Interface().(ast.Expr); ok && !val.IsNil() {
				if old, ok := m[name]; ok {
					return match(nil, old, val)
				}
				m[name] = val
				return true
			}
		}
	}
	if !pattern.IsValid() || !val.IsValid() {
		return !pattern.IsValid() && !val.IsValid()
	}
	if pattern.Type() != val.Type() {
		return false
	}
	switch pattern.Type() {
	case identType:
		p := pattern.Interface().(*ast.Ident)
		v := val.Interface().(*ast.Ident)
		return p == nil && v == nil || p != nil && v != nil && p.Name == v.Name
	case objectPtrType, positionType:
		return true
	case callExprType:
		p := pattern.Interface().(*ast.CallExpr)
		v := val.Interface().(*ast.CallExpr)
		if p.Ellipsis.IsValid() != v.Ellipsis.IsValid() {
			return false
		}
	}
	p := reflect.Indirect(pattern)
	v := reflect.Indirect(val)
	if !p.IsValid() || !v.IsValid() {
		return !p.IsValid() && !v.IsValid()
	}
	switch p.Kind() {
	case reflect.Slice:
		if p.Len() != v.Len() {
			return false
		}
		for i := 0; i < p.Len(); i++ {
			if !match(m, p.Index(i), v.Index(i)) {
				return false
			}
		}
		return true
	case reflect.Struct:
		for i := 0; i < p.NumField(); i++ {
			if !match(m, p.Field(i), v.Field(i)) {
				return false
			}
		}
		return true
	case reflect.Interface:
		return match(m, p.Elem(), v.Elem())
	}
	return p.Interface() == v.Interface()
}

// markNoInline adds //go:noinline to the functions of spec.NoInline.
func markNoInline(spec *pkgSpec, job *fileJob, hits map[string]int) error {
	if len(spec.NoInline) == 0 || job.isTest {
		return nil
	}
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, job.name, job.src, parser.ParseComments)
	if err != nil {
		return err
	}
	var edits []edit
	for _, d := range f.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok {
			continue
		}
		for _, name := range spec.NoInline {
			if funcName(fd) == name {
				hits[name]++
				p := fset.Position(fd.Type.Func).Offset
				edits = append(edits, edit{start: p, end: p, text: "//go:noinline\n"})
			}
		}
	}
	job.src, err = applyEdits(job.src, edits)
	return err
}

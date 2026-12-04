package main

import (
	"go/ast"
	"go/parser"
	"go/token"
)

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

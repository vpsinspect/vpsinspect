package report

import (
	"fmt"
	"io"
)

// Terminal report output: errors writing to w are ignored (e.g. closed pipe).
func outPrintln(w io.Writer, a ...any) {
	_, _ = fmt.Fprintln(w, a...)
}

func outPrintf(w io.Writer, format string, a ...any) {
	_, _ = fmt.Fprintf(w, format, a...)
}
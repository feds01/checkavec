// Derived from pbcsvgsanitize (Apache-2.0) and changed for checkavec; see NOTICE.

// Command checkavec sanitises an SVG read from a file or stdin and writes the
// cleaned SVG to stdout. It is a small, known-good example of using the
// github.com/feds01/checkavec library.
//
// Usage:
//
//	checkavec icon.svg                 # sanitise a file to stdout
//	cat icon.svg | checkavec           # sanitise stdin
//	checkavec -report icon.svg         # also print what was removed to stderr
//	checkavec -inline icon.svg         # sanitise markup a page will embed in its HTML
//	checkavec -animated icon.svg       # keep safe SMIL animation
//	checkavec -max-bytes 1048576 in.svg
package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/feds01/checkavec"
)

func main() {
	report := flag.Bool("report", false, "print removed elements/attributes to stderr")
	inline := flag.Bool("inline", false, "parse as markup embedded in HTML, as a browser does")
	animated := flag.Bool("animated", false, "keep safe SMIL animation (the Animated policy)")
	maxBytes := flag.Int("max-bytes", 0, "maximum input size in bytes (0 = default)")
	maxDepth := flag.Int("max-depth", 0, "maximum element nesting depth (0 = default)")
	flag.Usage = usage
	flag.Parse()

	src, err := readInput(flag.Arg(0))
	if err != nil {
		fmt.Fprintln(os.Stderr, "checkavec:", err)
		os.Exit(1)
	}

	var opts []checkavec.Option
	if *animated {
		opts = append(opts, checkavec.WithPolicy(checkavec.Animated()))
	}
	if *maxBytes > 0 {
		opts = append(opts, checkavec.WithMaxBytes(*maxBytes))
	}
	if *maxDepth > 0 {
		opts = append(opts, checkavec.WithMaxDepth(*maxDepth))
	}

	sanitise := checkavec.Sanitise
	if *inline {
		sanitise = checkavec.SanitiseInline
	}

	out, res, err := sanitise(src, opts...)
	if err != nil {
		// Fail-closed: rejected input produces no output and a non-zero exit.
		fmt.Fprintln(os.Stderr, "checkavec: rejected:", err)
		os.Exit(1)
	}

	if *report {
		if res.Removed() {
			if len(res.RemovedElements) > 0 {
				fmt.Fprintln(os.Stderr, "removed elements:", res.RemovedElements)
			}
			if len(res.RemovedAttributes) > 0 {
				fmt.Fprintln(os.Stderr, "removed attributes:", res.RemovedAttributes)
			}
		} else {
			fmt.Fprintln(os.Stderr, "nothing removed")
		}
	}

	if _, err := os.Stdout.Write(out); err != nil {
		fmt.Fprintln(os.Stderr, "checkavec:", err)
		os.Exit(1)
	}
}

func readInput(path string) ([]byte, error) {
	if path == "" || path == "-" {
		return io.ReadAll(os.Stdin)
	}
	return os.ReadFile(path)
}

func usage() {
	fmt.Fprintln(os.Stderr, "Usage: checkavec [flags] [file]")
	fmt.Fprintln(os.Stderr, "       cat file.svg | checkavec [flags]")
	fmt.Fprintln(os.Stderr)
	fmt.Fprintln(os.Stderr, "Sanitises an SVG to a safe, presentational-only subset and writes it to stdout.")
	fmt.Fprintln(os.Stderr)
	fmt.Fprintln(os.Stderr, "Flags:")
	flag.PrintDefaults()
}

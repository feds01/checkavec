// Derived from pbcsvgsanitize (Apache-2.0) and changed for checkavec; see NOTICE.

package checkavec

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

// FuzzSanitise holds the document sanitiser to its invariants: it never panics,
// and any output is well-formed XML with only safe elements and attributes in
// it, which sanitising again leaves as it is.
func FuzzSanitise(f *testing.F) {
	seeds := []string{
		svgOpen + `<path d="M0 0h1v1H0z" fill="#000"/></svg>`,
		svgOpen + `<script>alert(1)</script></svg>`,
		svgOpen + `<rect onload="x" width="1" height="1"/></svg>`,
		svgOpen + `<use xlink:href="https://evil.example/#a"/></svg>`,
		svgOpen + `<foreignObject><b/></foreignObject></svg>`,
		svgOpen + `<rect><animate attributeName="opacity" to="0" dur="1s"/><set attributeName="href" to="javascript:x"/></rect></svg>`,
		`<?xml-stylesheet href="https://evil.example/x.css"?>` + svgOpen + `</svg>`,
		`<!DOCTYPE svg [ <!ENTITY x "y"> ]>` + svgOpen + `<title>&x;</title></svg>`,
		svgOpen + `</svg><rect/>`,
		svgOpen + `</svg><metadata/>`,
		svgOpen + `<rect mask="\75rl(https://evil.example/#a)"/></svg>`,
		`<div/>`,
		``,
	}
	for _, seed := range seeds {
		f.Add([]byte(seed), false)
		f.Add([]byte(seed), true)
	}

	f.Fuzz(func(t *testing.T, in []byte, animated bool) {
		policy := fuzzPolicy(animated)

		out, result, err := Sanitise(in, WithPolicy(policy))
		if err != nil {
			return // rejecting is a valid outcome
		}

		if out == nil || result == nil {
			t.Fatal("nil output or result with a nil error")
		}

		if err := reparse(out); err != nil {
			t.Fatalf("output is not well-formed XML: %v\ninput=%q\noutput=%q", err, in, out)
		}

		assertSafe(t, in, out, documentElements(t, out))

		again, _, err := Sanitise(out, WithPolicy(policy))
		if err != nil || !bytes.Equal(again, out) {
			t.Fatalf("sanitising the output changed it (%v)\ninput=%q\nonce =%q\ntwice=%q", err, in, out, again)
		}
	})
}

// FuzzSanitiseInline holds the inline sanitiser to the same invariants, and to
// the one that matters most for markup in a page: the HTML parser reads the
// output back as the same tree, so a browser can't find in it what the
// sanitiser didn't see. A change to that tree on a second reading is how
// mutation XSS starts.
func FuzzSanitiseInline(f *testing.F) {
	seeds := []string{
		`<svg viewBox="0 0 8 8"><circle r="4" fill="url(#g)"/><linearGradient id="g"/></svg>`,
		`<svg><script>alert(1)</script></svg>`,
		`<svg onload=alert(1)><use xlink:href="#a" href="https://evil.example"/></svg>`,
		`<svg><title><img src=x onerror=alert(1)></title></svg>`,
		`<svg><text><![CDATA[</text><img src=x onerror=alert(1)>]]></text></svg>`,
		`<svg><!--><img src=x onerror=alert(1)>--></svg>`,
		`<svg><p><style><img src=x onerror=alert(1)></style></svg>`,
		`<svg></p><style><a id="</style><img src=1 onerror=alert(1)>">`,
		`<svg><foreignObject><p><style><p title="</style><iframe onload=alert(1)>">`,
		`<svg><desc><svg><style><a title="</style><img src onerror=alert(1)>">`,
		`<math><mtext><table><mglyph><style><img src=x onerror=alert(1)>`,
		`<svg><rect><animate attributeName="width" to="9" dur="1s"/><set attributeName="href" to="javascript:x"/></rect></svg>`,
		`<svg><g><animateTransform attributeName="transform" type="rotate" to="360" dur="1s"/></g></svg>`,
		`<?xml version="1.0"?><!DOCTYPE svg><svg><rect width="1" width="2"/></svg>`,
		``,
	}
	for _, seed := range seeds {
		f.Add([]byte(seed), false)
		f.Add([]byte(seed), true)
	}

	f.Fuzz(func(t *testing.T, in []byte, animated bool) {
		policy := fuzzPolicy(animated)

		out, result, err := SanitiseInline(in, WithPolicy(policy))
		if err != nil {
			return // rejecting is a valid outcome
		}

		if out == nil || result == nil {
			t.Fatal("nil output or result with a nil error")
		}

		if err := reparse(out); err != nil {
			t.Fatalf("output is not well-formed XML: %v\ninput=%q\noutput=%q", err, in, out)
		}

		assertSafe(t, in, out, inlineElements(t, out))

		reread := rerender(t, out)
		if !bytes.Equal(reread, out) {
			t.Fatalf("the HTML parser reads the output as another tree\ninput =%q\noutput=%q\nreread=%q", in, out, reread)
		}

		again, _, err := SanitiseInline(out, WithPolicy(policy))
		if err != nil || !bytes.Equal(again, out) {
			t.Fatalf("sanitising the output changed it (%v)\ninput=%q\nonce =%q\ntwice=%q", err, in, out, again)
		}
	})
}

func fuzzPolicy(animated bool) *Policy {
	if animated {
		return Animated()
	}

	return Strict()
}

// element is an element as a safety check sees it, whichever parser read it.
type element struct {
	space string
	local string
	attrs []attr
}

// assertSafe checks what a browser would act on: only SVG elements, none of them
// script or a way into HTML, no handlers or style, references only to a local
// "#id", and no javascript: or CSS escape in a value.
func assertSafe(t *testing.T, in, out []byte, elements []element) {
	t.Helper()

	for _, el := range elements {
		if el.space != nsSVG || slices.Contains(neverElements, el.local) || el.local == "style" {
			t.Fatalf("output holds element {%s}%s\ninput=%q\noutput=%q", el.space, el.local, in, out)
		}

		for _, a := range el.attrs {
			lower := strings.ToLower(a.local)
			isRef := lower == "href" || strings.HasSuffix(lower, ":href")
			unsafe := strings.HasPrefix(lower, "on") || lower == "style" ||
				isRef && !strings.HasPrefix(a.value, "#") ||
				strings.Contains(strings.ToLower(a.value), "javascript:") ||
				a.space == "" && !isRef && strings.Contains(a.value, `\`)

			if unsafe {
				t.Fatalf("output holds %s=%q on %s\ninput=%q\noutput=%q", a.local, a.value, el.local, in, out)
			}
		}
	}
}

// documentElements reads the elements of an SVG file as an XML parser does.
func documentElements(t *testing.T, markup []byte) []element {
	t.Helper()

	var elements []element

	decoder := xml.NewDecoder(bytes.NewReader(markup))
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			return elements
		}

		if err != nil {
			t.Fatal(err)
		}

		if start, ok := token.(xml.StartElement); ok {
			elements = append(elements, element{space: start.Name.Space, local: start.Name.Local, attrs: documentAttrs(start.Attr)})
		}
	}
}

// inlineElements reads the elements of markup as a page's HTML parser does.
func inlineElements(t *testing.T, markup []byte) []element {
	t.Helper()

	var elements []element

	var walk func(node *html.Node)
	walk = func(node *html.Node) {
		if node.Type == html.ElementNode {
			el := element{space: inlineNamespace(node.Namespace), local: node.Data}
			for _, a := range node.Attr {
				el.attrs = append(el.attrs, attr{space: inlineAttrNamespace(a), local: a.Key, value: a.Val})
			}

			elements = append(elements, el)
		}

		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}

	for _, node := range parseInline(t, markup) {
		walk(node)
	}

	return elements
}

func parseInline(t *testing.T, markup []byte) []*html.Node {
	t.Helper()

	body := &html.Node{Type: html.ElementNode, Data: "body", DataAtom: atom.Body}

	nodes, err := html.ParseFragment(bytes.NewReader(markup), body)
	if err != nil {
		t.Fatal(err)
	}

	return nodes
}

// rerender parses markup as a page would and renders what the parser built.
func rerender(t *testing.T, markup []byte) []byte {
	t.Helper()

	var out bytes.Buffer
	for _, node := range parseInline(t, markup) {
		if err := html.Render(&out, node); err != nil {
			t.Fatal(err)
		}
	}

	return out.Bytes()
}

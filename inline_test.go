package checkavec

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"
)

const inlineRoot = `<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink">`

func TestSanitiseInline(t *testing.T) {
	tests := []struct {
		name            string
		in              string
		want            string
		wantRemovedEl   []string
		wantRemovedAttr []string
	}{
		{
			name: "clean icon keeps its camelCase names",
			in:   `<svg viewBox="0 0 24 24"><linearGradient id="g" gradientTransform="rotate(90)"><stop offset="0" stop-color="#fff"/></linearGradient><path d="M0 0h1" fill="url(#g)"/></svg>`,
			want: inlineRoot[:len(inlineRoot)-1] + ` viewBox="0 0 24 24"><linearGradient id="g" gradientTransform="rotate(90)"><stop offset="0" stop-color="#fff"></stop></linearGradient><path d="M0 0h1" fill="url(#g)"></path></svg>`,
		},
		{
			name: "local xlink:href survives",
			in:   `<svg xmlns:xlink="http://www.w3.org/1999/xlink"><use xlink:href="#a"/></svg>`,
			want: inlineRoot + `<use xlink:href="#a"></use></svg>`,
		},
		{
			name:            "external href and prefixed names go",
			in:              `<svg><use href="https://evil.example/#a" x:href="#a" xlink:href="data:image/svg+xml,x"/></svg>`,
			want:            inlineRoot + `<use></use></svg>`,
			wantRemovedAttr: []string{"href", "x:href", "xlink:href"},
		},
		{
			name:          "script goes, even under an xhtml xmlns that only XML honours",
			in:            `<svg xmlns="http://www.w3.org/1999/xhtml"><script>alert(1)</script><rect width="1"/></svg>`,
			want:          inlineRoot + `<rect width="1"></rect></svg>`,
			wantRemovedEl: []string{"script"},
		},
		{
			name:            "event handlers go, whatever their case",
			in:              `<svg ONLOAD="alert(1)"><rect onClick="alert(1)" width="1"/></svg>`,
			want:            inlineRoot + `<rect width="1"></rect></svg>`,
			wantRemovedAttr: []string{"onclick", "onload"},
		},
		{
			name:          "HTML inside title, an integration point, goes",
			in:            `<svg><title>Logo<img src="x" onerror="alert(1)"></title></svg>`,
			want:          inlineRoot + `<title>Logo</title></svg>`,
			wantRemovedEl: []string{"html:img"},
		},
		{
			name: "CDATA is text in HTML, and stays escaped",
			in:   `<svg><text><![CDATA[</text><img src=x onerror=alert(1)>]]></text></svg>`,
			want: inlineRoot + `<text>&lt;/text&gt;&lt;img src=x onerror=alert(1)&gt;</text></svg>`,
		},
		{
			name:          "foreignObject goes with its HTML",
			in:            `<svg><foreignObject><div onclick="alert(1)">x</div></foreignObject><rect width="1"/></svg>`,
			want:          inlineRoot + `<rect width="1"></rect></svg>`,
			wantRemovedEl: []string{"foreignObject"},
		},
		{
			name: "prolog, doctype and comments are ignored",
			in:   `<?xml version="1.0"?><!DOCTYPE svg><!-- logo --><svg><!-- inner --><rect width="1"/></svg>` + "\n",
			want: inlineRoot + `<rect width="1"></rect></svg>`,
		},
		{
			name: "a repeated attribute keeps its first value",
			in:   `<svg><rect width="1" width="2"/></svg>`,
			want: inlineRoot + `<rect width="1"></rect></svg>`,
		},
		{
			name:            "aria names are letters only",
			in:              `<svg aria-label="Logo" aria-x"y="1"></svg>`,
			want:            inlineRoot[:len(inlineRoot)-1] + ` aria-label="Logo"></svg>`,
			wantRemovedAttr: []string{`aria-x"y`},
		},
		{
			name: "quotes and angle brackets in values are escaped",
			in:   `<svg><text font-family='a"b<c'>1 &lt; 2</text></svg>`,
			want: inlineRoot + `<text font-family="a&#34;b&lt;c">1 &lt; 2</text></svg>`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out, result, err := SanitiseInline([]byte(tc.in))
			if err != nil {
				t.Fatal(err)
			}

			if string(out) != tc.want {
				t.Errorf("output\n got %s\nwant %s", out, tc.want)
			}

			if !slices.Equal(result.RemovedElements, tc.wantRemovedEl) {
				t.Errorf("removed elements: got %v, want %v", result.RemovedElements, tc.wantRemovedEl)
			}

			if !slices.Equal(result.RemovedAttributes, tc.wantRemovedAttr) {
				t.Errorf("removed attributes: got %v, want %v", result.RemovedAttributes, tc.wantRemovedAttr)
			}

			if err := reparse(out); err != nil {
				t.Errorf("output is not well-formed XML: %v", err)
			}

			again, _, err := SanitiseInline(out)
			if err != nil || !bytes.Equal(again, out) {
				t.Errorf("sanitising the output changed it: %s (%v)", again, err)
			}
		})
	}
}

func TestSanitiseInlineRefuses(t *testing.T) {
	tests := []struct {
		name string
		in   string
		opts []Option
	}{
		{name: "empty", in: ""},
		{name: "no svg", in: `<div></div>`},
		{name: "text beside it", in: `hello<svg></svg>`},
		{name: "two svgs", in: `<svg></svg><svg></svg>`},
		{name: "a p closes the svg", in: `<svg><p>x</p></svg>`},
		{name: "an img in style closes the svg", in: `<svg><style><img src=x onerror=alert(1)></style></svg>`},
		{name: "an HTML comment that XML reads differently", in: `<svg><!--><img src=x onerror=alert(1)>--></svg>`},
		{name: "math root", in: `<math></math>`},
		{name: "invalid UTF-8", in: "<svg>\xff</svg>"},
		{name: "a control character XML forbids", in: "<svg>\x14</svg>"},
		{name: "a reference to one", in: `<svg><text x="&#20;">1</text></svg>`},
		{name: "too deep", in: `<svg><g><g><rect/></g></g></svg>`, opts: []Option{WithMaxDepth(2)}},
		{name: "too large", in: `<svg><rect width="1"/></svg>`, opts: []Option{WithMaxBytes(10)}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out, _, err := SanitiseInline([]byte(tc.in), tc.opts...)
			if err == nil {
				t.Fatalf("want an error, got %s", out)
			}

			if out != nil {
				t.Errorf("want no output with the error, got %s", out)
			}
		})
	}
}

// The HTML parser lower-cases names and restores SVG's camelCase from a fixed
// table, so a name missing from it would be dropped inline but not in a file.
func TestStrictNamesSurviveTheHTMLParser(t *testing.T) {
	for _, element := range Strict().spec.Elements {
		in := fmt.Sprintf(`<svg><%s></%s></svg>`, element, element)
		if element == "svg" {
			in = `<svg><svg></svg></svg>`
		}

		_, result, err := SanitiseInline([]byte(in))
		if err != nil || len(result.RemovedElements) > 0 {
			t.Errorf("element %s: removed %v, error %v", element, result.RemovedElements, err)
		}
	}

	for _, attribute := range Strict().spec.Attributes {
		_, result, err := SanitiseInline([]byte(fmt.Sprintf(`<svg %s="1"></svg>`, attribute)))
		if err != nil || len(result.RemovedAttributes) > 0 {
			t.Errorf("attribute %s: removed %v, error %v", attribute, result.RemovedAttributes, err)
		}
	}
}

func ExampleSanitiseInline() {
	in := `<svg viewBox="0 0 8 8" onload="alert(1)"><circle r="4"/><script>alert(2)</script></svg>`

	out, result, err := SanitiseInline([]byte(in))
	if err != nil {
		panic(err)
	}

	fmt.Println(strings.TrimSpace(string(out)))
	fmt.Println(result.RemovedElements, result.RemovedAttributes)
	// Output:
	// <svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" viewBox="0 0 8 8"><circle r="4"></circle></svg>
	// [script] [onload]
}

package checkavec

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

const nsHTML = "http://www.w3.org/1999/xhtml"

// SanitiseInline is a convenience wrapper around New(opts...).SanitiseInline.
func SanitiseInline(src []byte, opts ...Option) ([]byte, *Result, error) {
	return New(opts...).SanitiseInline(src)
}

// SanitiseInline sanitises SVG markup that a page will embed in its HTML, such
// as an icon written into a template. It parses src with the HTML parser, as a
// browser does inside <body>, so every decision is made on the tree the browser
// will build, not on an XML reading of the same bytes that the browser never
// sees.
//
// src must hold one <svg> element. An XML declaration, a DOCTYPE, comments and
// whitespace around it are ignored. Anything else beside it is an error, and so
// is an element that leaves the SVG while it is parsed: in HTML, a <p> or <img>
// inside an <svg> closes it.
//
// The output is the <svg> element, as HTML that is also well-formed XML, with
// the SVG and XLink namespaces declared on it.
func (s *Sanitiser) SanitiseInline(src []byte) ([]byte, *Result, error) {
	if len(src) == 0 {
		return nil, nil, errors.New("checkavec: empty input")
	}

	if len(src) > s.cfg.maxBytes {
		return nil, nil, fmt.Errorf("checkavec: input of %d bytes exceeds limit of %d", len(src), s.cfg.maxBytes)
	}

	if !utf8.Valid(src) {
		return nil, nil, errors.New("checkavec: input is not valid UTF-8")
	}

	body := &html.Node{Type: html.ElementNode, Data: "body", DataAtom: atom.Body}

	nodes, err := html.ParseFragment(bytes.NewReader(src), body)
	if err != nil {
		return nil, nil, fmt.Errorf("checkavec: parse: %w", err)
	}

	root, err := singleSVG(nodes)
	if err != nil {
		return nil, nil, err
	}

	removed := newRemovals()
	s.cleanInlineElement(root, removed)
	root.Attr = append([]html.Attribute{
		{Key: "xmlns", Val: nsSVG},
		{Namespace: "xmlns", Key: "xlink", Val: nsXLink},
	}, root.Attr...)

	if err := s.cleanInlineChildren(root, 1, removed); err != nil {
		return nil, nil, err
	}

	var out bytes.Buffer
	if err := html.Render(&out, root); err != nil {
		return nil, nil, fmt.Errorf("checkavec: render: %w", err)
	}

	// HTML allows control characters that XML forbids, raw or as references
	// such as &#20;, and the output must read as XML too.
	if index := bytes.IndexFunc(out.Bytes(), notXMLChar); index >= 0 {
		character, _ := utf8.DecodeRune(out.Bytes()[index:])

		return nil, nil, fmt.Errorf("checkavec: markup holds U+%04X, which XML forbids", character)
	}

	return out.Bytes(), removed.result(), nil
}

// notXMLChar reports a character outside XML 1.0's Char production.
func notXMLChar(character rune) bool {
	switch {
	case character == '\t', character == '\n', character == '\r':
		return false
	case character < 0x20, character == 0xFFFE, character == 0xFFFF:
		return true
	default:
		return false
	}
}

// singleSVG returns the one <svg> element among the fragment's top-level nodes.
func singleSVG(nodes []*html.Node) (*html.Node, error) {
	var root *html.Node

	for _, node := range nodes {
		switch node.Type {
		case html.CommentNode, html.DoctypeNode:
			continue
		case html.TextNode:
			if strings.TrimSpace(node.Data) == "" {
				continue
			}

			return nil, errors.New("checkavec: text outside the <svg> element")
		case html.ElementNode:
			if root != nil || node.Namespace != "svg" || node.Data != "svg" {
				return nil, fmt.Errorf("checkavec: markup is not a single <svg> element: found <%s> beside it", inlineLabel(node))
			}

			root = node
		default:
			return nil, errors.New("checkavec: markup is not a single <svg> element")
		}
	}

	if root == nil {
		return nil, errors.New("checkavec: no <svg> element found")
	}

	return root, nil
}

func (s *Sanitiser) cleanInlineChildren(parent *html.Node, depth int, removed *removals) error {
	for child := parent.FirstChild; child != nil; {
		next := child.NextSibling

		switch child.Type {
		case html.ElementNode:
			if depth+1 > s.cfg.maxDepth {
				return fmt.Errorf("checkavec: nesting exceeds limit of %d", s.cfg.maxDepth)
			}

			// The HTML spec's table of SVG names predates SVG 2, so the parser
			// lower-cases a name such as feDropShadow. Browsers restore it.
			if canonical, ok := s.cfg.policy.elementCase[child.Data]; ok && child.Namespace == "svg" {
				child.Data = canonical
			}

			if !s.cleanInlineElement(child, removed) {
				removed.elements[inlineLabel(child)] = true
				parent.RemoveChild(child)

				break
			}

			if err := s.cleanInlineChildren(child, depth+1, removed); err != nil {
				return err
			}
		case html.TextNode:
			// Text is escaped when rendered.
		default:
			parent.RemoveChild(child)
		}

		child = next
	}

	return nil
}

// cleanInlineElement keeps the attributes the policy allows on node, or reports
// false when node must go.
func (s *Sanitiser) cleanInlineElement(node *html.Node, removed *removals) bool {
	if !s.cfg.policy.keepsElement(inlineNamespace(node.Namespace), node.Data) {
		return false
	}

	attrs := make([]attr, 0, len(node.Attr))
	for _, a := range node.Attr {
		space := inlineAttrNamespace(a)
		if space != nsXMLNS { // re-declared on the root
			attrs = append(attrs, attr{space: space, local: a.Key, value: a.Val})
		}
	}

	decided := s.cfg.policy.decide(node.Data, attrs)
	if decided.drop {
		return false
	}

	for _, label := range decided.removed {
		removed.attributes[label] = true
	}

	node.Attr = node.Attr[:0]
	for _, kept := range decided.keep {
		node.Attr = append(node.Attr, renderedAttr(kept.name, kept.value))
	}

	return true
}

// inlineNamespace turns the HTML parser's element namespace into its URI.
func inlineNamespace(namespace string) string {
	switch namespace {
	case "svg":
		return nsSVG
	case "":
		return nsHTML
	default:
		return "{" + namespace + "}"
	}
}

// inlineAttrNamespace turns the HTML parser's attribute namespace into its URI.
// The parser files xmlns:xlink under "xmlns" but leaves a bare xmlns, and any
// other prefix, in the attribute's name.
func inlineAttrNamespace(a html.Attribute) string {
	switch {
	case a.Namespace == "xlink":
		return nsXLink
	case a.Namespace == "xml":
		return nsXML
	case a.Namespace == "xmlns", a.Namespace == "" && (a.Key == "xmlns" || strings.HasPrefix(a.Key, "xmlns:")):
		return nsXMLNS
	default:
		return a.Namespace
	}
}

// renderedAttr turns a kept name back into the attribute the renderer writes.
func renderedAttr(name, value string) html.Attribute {
	if prefix, local, ok := strings.Cut(name, ":"); ok {
		return html.Attribute{Namespace: prefix, Key: local, Val: value}
	}

	return html.Attribute{Key: name, Val: value}
}

func inlineLabel(node *html.Node) string {
	switch node.Namespace {
	case "svg":
		return node.Data
	case "":
		return "html:" + node.Data
	default:
		return node.Namespace + ":" + node.Data
	}
}

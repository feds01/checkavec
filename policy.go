// Derived from pbcsvgsanitize (Apache-2.0) and changed for checkavec; see NOTICE.

package checkavec

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"slices"
	"strings"
	"sync"
)

// allowlistJSON holds the allowlist and the animation rules, which Animated reads
// and Strict reads without the animation. Another sanitiser, such as a DOMPurify
// config, can read the same file to apply the same rules.
//
//go:embed allowlist.json
var allowlistJSON []byte

// Policy is an allowlist: the SVG elements that survive, the attributes they may
// keep, and, if the policy allows animation, the rules an animation must pass. A
// Policy is read-only, so goroutines can share one.
//
// A few rules hold under every policy, as they are what makes the output safe:
// event handlers and style are always dropped, href and xlink:href survive only
// as a local "#id", and a value that holds javascript:, a backslash, or a CSS
// function that could load something other than a local "#id" loses its attribute.
type Policy struct {
	spec       policySpec
	elements   map[string]bool
	attributes map[string]bool
	animation  *animation

	// elementCase maps a lower-cased element name to the policy's, for names the
	// HTML parser has no camelCase for.
	elementCase map[string]string
}

// policySpec is a policy's JSON form. Names are in SVG's own case, as in "viewBox".
type policySpec struct {
	Elements   []string       `json:"elements"`
	Attributes []string       `json:"attributes"`
	Animation  *animationSpec `json:"animation,omitempty"`
}

// neverElements can't be allowed by any policy: each runs script or embeds HTML.
var neverElements = []string{"script", "foreignObject", "iframe", "handler", "listener"}

var embedded = sync.OnceValues(func() (strict, animated *Policy) {
	animated, err := ParsePolicy(allowlistJSON)
	if err != nil {
		panic(fmt.Sprintf("checkavec: the embedded allowlist is invalid: %v", err))
	}

	spec := animated.spec
	spec.Animation = nil

	strict, err = spec.compile()
	if err != nil {
		panic(fmt.Sprintf("checkavec: the embedded allowlist is invalid: %v", err))
	}

	return strict, animated
})

// Strict returns the default policy, for SVG files: shapes, paths, text,
// gradients and patterns, clipping, masking, markers, and the filter primitives
// that load nothing. Among what it leaves out are style, which can import CSS;
// switch, which can embed HTML; a, image and feImage, which navigate or load;
// SMIL animation, which can animate an attribute to a URL; and metadata.
func Strict() *Policy {
	strict, _ := embedded()

	return strict
}

// Animated returns Strict with SMIL animation of presentation: animate and set
// may animate opacity, position, size, colour, stroke, visibility and display,
// and animateTransform may animate transform. An animation that names another
// attribute, has an href, or holds a value with a colon, "javascript" or
// "url(" is dropped whole. animateMotion and mpath stay out.
func Animated() *Policy {
	_, animated := embedded()

	return animated
}

// ParsePolicy builds a policy from its JSON form, as in allowlist.json. It
// refuses a policy that lists a name a fixed rule decides, such as "onload",
// "href" or "script".
func ParsePolicy(data []byte) (*Policy, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()

	var spec policySpec
	if err := decoder.Decode(&spec); err != nil {
		return nil, fmt.Errorf("checkavec: policy: %w", err)
	}

	return spec.compile()
}

func (spec policySpec) compile() (*Policy, error) {
	if err := spec.validate(); err != nil {
		return nil, fmt.Errorf("checkavec: policy: %w", err)
	}

	slices.Sort(spec.Elements)
	spec.Elements = slices.Compact(spec.Elements)
	slices.Sort(spec.Attributes)
	spec.Attributes = slices.Compact(spec.Attributes)

	policy := &Policy{
		spec:        spec,
		elements:    setOf(spec.Elements),
		attributes:  setOf(spec.Attributes),
		elementCase: map[string]string{},
	}

	if spec.Animation != nil {
		compiled, err := compileAnimation(spec.Animation)
		if err != nil {
			return nil, fmt.Errorf("checkavec: policy: %w", err)
		}

		policy.animation = compiled
	}

	for element := range policy.elementNames() {
		policy.elementCase[strings.ToLower(element)] = element
	}

	return policy, nil
}

// MarshalJSON writes the policy in the form ParsePolicy reads, with sorted names.
func (p *Policy) MarshalJSON() ([]byte, error) {
	return json.Marshal(p.spec)
}

func (spec policySpec) validate() error {
	var problems []error

	if !slices.Contains(spec.Elements, "svg") {
		problems = append(problems, errors.New(`elements must include "svg"`))
	}

	for _, element := range spec.Elements {
		if slices.Contains(neverElements, element) {
			problems = append(problems, fmt.Errorf("element %q is never allowed", element))
		}

		if spec.Animation != nil && spec.Animation.Targets[element] != nil {
			problems = append(problems, fmt.Errorf("element %q is in both elements and animation", element))
		}
	}

	for _, attribute := range spec.Attributes {
		if decidedByFixedRule(attribute) {
			problems = append(problems, fmt.Errorf("attribute %q is decided by a fixed rule", attribute))
		}
	}

	return errors.Join(problems...)
}

// decidedByFixedRule reports whether every policy decides name the same way.
func decidedByFixedRule(name string) bool {
	lower := strings.ToLower(name)

	return lower == "href" || lower == "style" || strings.HasPrefix(lower, "on") || strings.Contains(lower, ":")
}

// elementNames yields every element the policy keeps, animation included.
func (p *Policy) elementNames() iter.Seq[string] {
	return func(yield func(string) bool) {
		for _, element := range p.spec.Elements {
			if !yield(element) {
				return
			}
		}

		if p.animation == nil {
			return
		}

		for element := range p.animation.targets {
			if !yield(element) {
				return
			}
		}
	}
}

// keepsElement reports whether an element may survive. An animation can still
// be dropped by decide.
func (p *Policy) keepsElement(space, local string) bool {
	if !isSVGNS(space) {
		return false
	}

	return p.elements[local] || p.animation != nil && p.animation.targets[local] != nil
}

// decision is what a policy makes of one element's attributes.
type decision struct {
	keep    []keptAttr
	removed []string // labels for the report
	drop    bool     // drop the element and its subtree
}

// keptAttr is an attribute to write, its name with its canonical prefix.
type keptAttr struct {
	name  string
	value string
}

// decide decides an element's attributes. A repeated name keeps its first value,
// as browsers do.
func (p *Policy) decide(element string, attrs []attr) decision {
	if p.animation != nil && p.animation.targets[element] != nil {
		return p.animation.decide(element, attrs)
	}

	var result decision

	seen := map[string]bool{}

	for _, a := range attrs {
		name, value, ok := p.keepAttr(a)
		if !ok {
			result.removed = append(result.removed, nameLabel(a.space, a.local))

			continue
		}

		if !seen[name] {
			seen[name] = true
			result.keep = append(result.keep, keptAttr{name: name, value: value})
		}
	}

	return result
}

// attr is an attribute as a policy sees it, whichever parser read it: space is
// a namespace URI.
type attr struct {
	space string
	local string
	value string
}

// keepAttr decides whether an attribute survives. It returns the name to write,
// with its canonical prefix, and the value, or ok=false to drop it.
func (p *Policy) keepAttr(a attr) (name, value string, ok bool) {
	switch a.space {
	case nsXLink:
		if a.local == "href" {
			if h, ok := safeLocalRef(a.value); ok {
				return "xlink:href", h, true
			}
		}

		return "", "", false
	case nsXML:
		if a.local == "lang" || a.local == "space" {
			return "xml:" + a.local, a.value, true
		}

		return "", "", false
	case "", nsSVG:
		return p.keepPlainAttr(a.local, a.value)
	default:
		return "", "", false
	}
}

// keepPlainAttr decides an attribute in the SVG namespace, or in none.
func (p *Policy) keepPlainAttr(local, value string) (name, out string, ok bool) {
	lower := strings.ToLower(local)

	switch {
	case lower == "href":
		if h, ok := safeLocalRef(value); ok {
			return "href", h, true
		}

		return "", "", false
	case strings.HasPrefix(lower, "on"), lower == "style":
		return "", "", false
	case isARIA(local), p.attributes[local]:
		if safeValue(value) {
			return local, value, true
		}

		return "", "", false
	default:
		return "", "", false
	}
}

// isARIA reports whether name is an aria-* attribute. The suffix is limited to
// letters because the HTML tokenizer lets quotes and "<" into a name.
func isARIA(name string) bool {
	suffix, ok := strings.CutPrefix(name, "aria-")
	if !ok || suffix == "" {
		return false
	}

	return strings.Trim(suffix, "abcdefghijklmnopqrstuvwxyz") == ""
}

// safeLocalRef accepts only a local fragment reference ("#id"); everything else
// (http(s):, //, data:, javascript:, relative paths, ...) is rejected so a
// sanitised SVG never dereferences an external resource.
func safeLocalRef(v string) (string, bool) {
	h := strings.TrimSpace(v)
	if h == "" || !strings.HasPrefix(h, "#") {
		return "", false
	}

	if strings.ContainsAny(h, " \t\r\n") {
		return "", false
	}

	return h, true
}

// loadingFunctions are the CSS functions besides url() that load what they name.
var loadingFunctions = []string{"image-set(", "image(", "src("}

// safeValue rejects attribute values that would reach off-origin or execute:
// a javascript: scheme, a url(...) funciri whose target is not a local "#id", or
// another function that loads. A backslash goes too, as CSS reads "\75rl(" as "url(".
func safeValue(v string) bool {
	lv := strings.ToLower(v)
	if strings.Contains(lv, "javascript:") || strings.Contains(lv, `\`) {
		return false
	}

	for _, function := range loadingFunctions {
		if strings.Contains(lv, function) {
			return false
		}
	}

	if strings.Contains(lv, "url(") && hasNonLocalURL(lv) {
		return false
	}

	return true
}

// hasNonLocalURL scans an already-lower-cased value for url(...) targets that
// are not local "#id" fragment references.
func hasNonLocalURL(lower string) bool {
	s := lower
	for {
		i := strings.Index(s, "url(")
		if i < 0 {
			return false
		}

		rest := s[i+len("url("):]
		j := strings.IndexByte(rest, ')')
		if j < 0 {
			return true // malformed url( — treat as unsafe
		}

		arg := strings.TrimSpace(rest[:j])
		arg = strings.Trim(arg, `"'`)
		arg = strings.TrimSpace(arg)
		if !strings.HasPrefix(arg, "#") {
			return true
		}

		s = rest[j+1:]
	}
}

func isSVGNS(ns string) bool {
	return ns == nsSVG || ns == ""
}

func setOf(names []string) map[string]bool {
	set := make(map[string]bool, len(names))
	for _, name := range names {
		set[name] = true
	}

	return set
}

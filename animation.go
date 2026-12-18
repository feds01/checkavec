package checkavec

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// animationSpec is the JSON form of a policy's SMIL rules.
type animationSpec struct {
	// Targets lists, for each animation element, the attributes it may animate.
	Targets map[string][]string `json:"targets"`

	// Values are the attributes that hold animated values, and the substrings
	// none of them may contain, compared in lower case.
	Values struct {
		Attributes []string `json:"attributes"`
		Forbidden  []string `json:"forbidden"`
	} `json:"values"`

	// Timing maps each timing attribute to the pattern its value must match.
	Timing map[string]string `json:"timing"`

	// Attributes an animation element may keep besides those above.
	Attributes []string `json:"attributes"`
}

// animation is a policy's compiled SMIL rules.
//
// An animation keeps its effect exactly as written or goes whole: a removed
// target or value would leave the animation changing something its author
// didn't mean, such as its parent's link.
type animation struct {
	targets    map[string]map[string]bool
	values     map[string]bool
	forbidden  []string
	timing     map[string]*regexp.Regexp
	attributes map[string]bool
}

func compileAnimation(spec *animationSpec) (*animation, error) {
	var problems []error

	compiled := &animation{
		targets:    map[string]map[string]bool{},
		values:     setOf(spec.Values.Attributes),
		forbidden:  spec.Values.Forbidden,
		timing:     map[string]*regexp.Regexp{},
		attributes: setOf(spec.Attributes),
	}

	for element, targets := range spec.Targets {
		if slices.Contains(neverElements, element) {
			problems = append(problems, fmt.Errorf("animation element %q is never allowed", element))
		}

		for _, target := range targets {
			if decidedByFixedRule(target) || strings.Contains(strings.ToLower(target), "href") {
				problems = append(problems, fmt.Errorf("%s may not animate %q", element, target))
			}
		}

		compiled.targets[element] = setOf(targets)
	}

	if len(spec.Values.Attributes) > 0 && len(spec.Values.Forbidden) == 0 {
		problems = append(problems, errors.New("animated values need a forbidden list"))
	}

	for name, pattern := range spec.Timing {
		if !strings.HasPrefix(pattern, "^") || !strings.HasSuffix(pattern, "$") {
			problems = append(problems, fmt.Errorf("timing pattern for %q must be anchored with ^ and $", name))

			continue
		}

		expression, err := regexp.Compile(pattern)
		if err != nil {
			problems = append(problems, fmt.Errorf("timing pattern for %q: %w", name, err))

			continue
		}

		compiled.timing[name] = expression
	}

	return compiled, errors.Join(problems...)
}

// decide keeps an animation element's attributes, or drops the element when a
// check fails. An attribute no rule names is dropped on its own, so that one
// an export tool adds, such as attributeType, doesn't cost the animation.
func (a *animation) decide(element string, attrs []attr) decision {
	var result decision

	hasTarget := false
	seen := map[string]bool{}

	for _, at := range attrs {
		lower := strings.ToLower(at.local)
		if lower == "href" || strings.HasSuffix(lower, ":href") {
			return decision{drop: true}
		}
	}

	for _, at := range attrs {
		label := nameLabel(at.space, at.local)

		if at.space != "" && at.space != nsSVG {
			result.removed = append(result.removed, label)

			continue
		}

		switch {
		case at.local == "attributeName":
			if !a.targets[element][at.value] {
				return decision{drop: true}
			}

			hasTarget = true
		case a.values[at.local]:
			if !a.safeValue(at.value) {
				return decision{drop: true}
			}
		case a.timing[at.local] != nil:
			if !a.timing[at.local].MatchString(at.value) {
				return decision{drop: true}
			}
		case a.attributes[at.local] && safeValue(at.value):
		default:
			result.removed = append(result.removed, label)

			continue
		}

		if !seen[at.local] {
			seen[at.local] = true
			result.keep = append(result.keep, keptAttr{name: at.local, value: at.value})
		}
	}

	if !hasTarget {
		return decision{drop: true}
	}

	return result
}

func (a *animation) safeValue(value string) bool {
	if !safeValue(value) {
		return false
	}

	lower := strings.ToLower(value)

	for _, forbidden := range a.forbidden {
		if strings.Contains(lower, forbidden) {
			return false
		}
	}

	return true
}

package checkavec

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestAllowlistIsCanonical(t *testing.T) {
	var spec policySpec
	if err := json.Unmarshal(allowlistJSON, &spec); err != nil {
		t.Fatal(err)
	}

	for name, names := range map[string][]string{"elements": spec.Elements, "attributes": spec.Attributes} {
		if !slices.IsSorted(names) || len(slices.Compact(slices.Clone(names))) != len(names) {
			t.Errorf("allowlist.json %s must be sorted and unique", name)
		}
	}
}

func TestPolicyRoundTrip(t *testing.T) {
	data, err := json.Marshal(Strict())
	if err != nil {
		t.Fatal(err)
	}

	parsed, err := ParsePolicy(data)
	if err != nil {
		t.Fatal(err)
	}

	if !reflect.DeepEqual(parsed.spec, Strict().spec) {
		t.Errorf("round trip changed the policy:\n got %+v\nwant %+v", parsed.spec, Strict().spec)
	}
}

func TestParsePolicyRefuses(t *testing.T) {
	tests := []struct {
		name string
		json string
		want string
	}{
		{name: "no svg", json: `{"elements": ["g"], "attributes": []}`, want: `must include "svg"`},
		{name: "script", json: `{"elements": ["svg", "script"], "attributes": []}`, want: `"script" is never allowed`},
		{name: "foreignObject", json: `{"elements": ["svg", "foreignObject"], "attributes": []}`, want: `"foreignObject" is never allowed`},
		{name: "event handler", json: `{"elements": ["svg"], "attributes": ["onload"]}`, want: `"onload" is decided by a fixed rule`},
		{name: "href", json: `{"elements": ["svg"], "attributes": ["HREF"]}`, want: `"HREF" is decided by a fixed rule`},
		{name: "style", json: `{"elements": ["svg"], "attributes": ["style"]}`, want: `"style" is decided by a fixed rule`},
		{name: "prefixed", json: `{"elements": ["svg"], "attributes": ["xlink:href"]}`, want: `"xlink:href" is decided by a fixed rule`},
		{name: "unknown field", json: `{"elements": ["svg"], "attributes": [], "extra": true}`, want: `unknown field "extra"`},
		{name: "not json", json: `elements`, want: `invalid character`},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParsePolicy([]byte(tc.json))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got error %v, want one containing %q", err, tc.want)
			}
		})
	}
}

func TestWithPolicyNarrowsTheAllowlist(t *testing.T) {
	policy, err := ParsePolicy([]byte(`{"elements": ["svg", "rect"], "attributes": ["width"]}`))
	if err != nil {
		t.Fatal(err)
	}

	out, result, err := Sanitise([]byte(svgOpen+`<rect width="1" height="1"/><circle r="1"/></svg>`), WithPolicy(policy))
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(string(out), `<rect width="1">`) {
		t.Errorf("want the rect with only its width, got %s", out)
	}

	if !slices.Equal(result.RemovedElements, []string{"circle"}) || !slices.Equal(result.RemovedAttributes, []string{"height"}) {
		t.Errorf("want circle and height removed, got %+v", result)
	}
}

func TestFixedRulesHoldUnderEveryPolicy(t *testing.T) {
	policy, err := ParsePolicy([]byte(`{"elements": ["svg", "use"], "attributes": ["fill"]}`))
	if err != nil {
		t.Fatal(err)
	}

	in := svgOpen + `<use href="https://evil.example/#a" onclick="x" fill="url(https://evil.example/p)"/></svg>`

	out, _, err := Sanitise([]byte(in), WithPolicy(policy))
	if err != nil {
		t.Fatal(err)
	}

	if strings.Contains(string(out), "evil.example") || strings.Contains(string(out), "onclick") {
		t.Errorf("a fixed rule didn't hold: %s", out)
	}
}

func ExampleWithPolicy() {
	policy, err := ParsePolicy([]byte(`{"elements": ["svg", "circle"], "attributes": ["r", "fill"]}`))
	if err != nil {
		panic(err)
	}

	svg := `<svg xmlns="http://www.w3.org/2000/svg"><circle r="4" fill="red"/><rect width="4"/></svg>`

	out, result, err := Sanitise([]byte(svg), WithPolicy(policy))
	if err != nil {
		panic(err)
	}

	fmt.Println(strings.TrimPrefix(string(out), `<?xml version="1.0" encoding="UTF-8"?>`+"\n"))
	fmt.Println(result.RemovedElements)
	// Output:
	// <svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"><circle r="4" fill="red"></circle></svg>
	// [rect]
}

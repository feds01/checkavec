package checkavec

import (
	"slices"
	"strings"
	"testing"
)

func TestAnimatedKeepsSafeAnimation(t *testing.T) {
	tests := []struct {
		name            string
		animation       string
		wantRemovedAttr []string
	}{
		{
			name:      "a typing reveal",
			animation: `<animate attributeName="width" from="0" to="120" dur="2s" begin="0s" fill="freeze" repeatCount="indefinite"/>`,
		},
		{
			name:      "set visibility",
			animation: `<set attributeName="visibility" to="visible" begin="1s"/>`,
		},
		{
			name:      "a spinner",
			animation: `<animateTransform attributeName="transform" type="rotate" from="0 12 12" to="360 12 12" dur="1s" repeatCount="indefinite"/>`,
		},
		{
			name:      "keyframes and easing",
			animation: `<animate attributeName="opacity" values="0;1;0" keyTimes="0; 0.5; 1" calcMode="spline" keySplines="0.4 0 0.2 1; 0.4 0 0.2 1" dur="1s"/>`,
		},
		{
			name:      "a chain, by id",
			animation: `<animate id="first" attributeName="x" to="10" dur="1s"/><animate attributeName="y" to="5" begin="first.end+0.5s" dur="1s"/>`,
		},
		{
			name:      "colour",
			animation: `<animate attributeName="fill" values="#fff;rgb(0 0 0)" dur="1s"/>`,
		},
		{
			name:            "an attribute no rule names goes on its own",
			animation:       `<animate attributeName="opacity" attributeType="XML" onbegin="alert(1)" to="0" dur="1s"/>`,
			wantRemovedAttr: []string{"attributeType", "onbegin"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out, result, err := SanitiseInline([]byte(`<svg><rect width="1">`+tc.animation+`</rect></svg>`), WithPolicy(Animated()))
			if err != nil {
				t.Fatal(err)
			}

			if len(result.RemovedElements) > 0 {
				t.Errorf("want the animation kept, removed %v: %s", result.RemovedElements, out)
			}

			if !slices.Equal(result.RemovedAttributes, tc.wantRemovedAttr) {
				t.Errorf("removed attributes: got %v, want %v", result.RemovedAttributes, tc.wantRemovedAttr)
			}

			if strings.Contains(string(out), "alert") {
				t.Errorf("a handler survived: %s", out)
			}
		})
	}
}

func TestAnimatedDropsUnsafeAnimation(t *testing.T) {
	tests := []struct {
		name      string
		animation string
	}{
		{name: "animating href into script", animation: `<set attributeName="href" to="javascript:alert(1)"/>`},
		{name: "animating xlink:href", animation: `<animate attributeName="xlink:href" values="#a;#b" dur="1s"/>`},
		{name: "upper-case name", animation: `<animate attributeName="HREF" to="x" dur="1s"/>`},
		{name: "prefixed name", animation: `<animate attributeName="x:href" to="x" dur="1s"/>`},
		{name: "name in another case", animation: `<animate attributeName="Opacity" to="0" dur="1s"/>`},
		{name: "name with a space", animation: `<animate attributeName=" opacity" to="0" dur="1s"/>`},
		{name: "a handler as target", animation: `<set attributeName="onclick" to="alert(1)"/>`},
		{name: "transform on animate", animation: `<animate attributeName="transform" to="scale(2)" dur="1s"/>`},
		{name: "opacity on animateTransform", animation: `<animateTransform attributeName="opacity" type="scale" to="2" dur="1s"/>`},
		{name: "no target", animation: `<animate to="0" dur="1s"/>`},
		{name: "url in a value", animation: `<set attributeName="fill" to="url(#g)"/>`},
		{name: "upper-case url", animation: `<set attributeName="fill" to="URL(https://evil.example/p)"/>`},
		{name: "url spelled with CSS escapes", animation: `<set attributeName="fill" to="u\72l(https\3a//evil.example/p)"/>`},
		{name: "javascript in values", animation: `<animate attributeName="opacity" values="0;JavaScript;1" dur="1s"/>`},
		{name: "a colon in a value", animation: `<animate attributeName="x" from="0" to="1:2" dur="1s"/>`},
		{name: "an href on the animation", animation: `<animate href="#target" attributeName="opacity" to="0" dur="1s"/>`},
		{name: "an xlink:href on the animation", animation: `<animate xlink:href="#target" attributeName="opacity" to="0" dur="1s"/>`},
		{name: "script in dur", animation: `<animate attributeName="opacity" to="0" dur="1s;javascript:alert(1)"/>`},
		{name: "a begin outside the pattern", animation: `<animate attributeName="opacity" to="0" begin="accessKey(a)" dur="1s"/>`},
		{name: "a bad type", animation: `<animateTransform attributeName="transform" type="matrix" to="1" dur="1s"/>`},
		{name: "animateMotion", animation: `<animateMotion path="M0 0h10" dur="1s"><mpath href="#p"/></animateMotion>`},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out, result, err := SanitiseInline([]byte(`<svg><rect width="1">`+tc.animation+`</rect></svg>`), WithPolicy(Animated()))
			if err != nil {
				t.Fatal(err)
			}

			if len(result.RemovedElements) == 0 {
				t.Fatalf("want the animation dropped: %s", out)
			}

			for _, element := range []string{"<animate", "<set", "<mpath"} {
				if strings.Contains(string(out), element) {
					t.Errorf("want no %s left: %s", element, out)
				}
			}
		})
	}
}

// Both parsers apply the same animation rules.
func TestAnimationRulesHoldInFiles(t *testing.T) {
	cases := []struct {
		animation string
		kept      bool
	}{
		{animation: `<animate attributeName="opacity" to="0" dur="1s"/>`, kept: true},
		{animation: `<set attributeName="href" to="javascript:alert(1)"/>`},
		{animation: `<animate xlink:href="#t" attributeName="opacity" to="0" dur="1s"/>`},
		{animation: `<set attributeName="fill" to="url(#g)"/>`},
	}

	for _, tc := range cases {
		in := svgOpen + `<rect width="1">` + tc.animation + `</rect></svg>`

		out, _, err := Sanitise([]byte(in), WithPolicy(Animated()))
		if err != nil {
			t.Fatal(err)
		}

		kept := strings.Contains(string(out), "<animate") || strings.Contains(string(out), "<set")
		if kept != tc.kept {
			t.Errorf("%s: kept %v, want %v: %s", tc.animation, kept, tc.kept, out)
		}
	}
}

func TestStrictDropsAllAnimation(t *testing.T) {
	_, result, err := SanitiseInline([]byte(`<svg><rect><animate attributeName="opacity" to="0" dur="1s"/></rect></svg>`))
	if err != nil {
		t.Fatal(err)
	}

	if !slices.Equal(result.RemovedElements, []string{"animate"}) {
		t.Errorf("want animate removed under Strict, got %v", result.RemovedElements)
	}
}

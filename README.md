# checkavec

> Make untrusted SVG safe to serve, keeping only what draws.

checkavec reads an SVG and writes it back with everything that can run script
or reach another site removed. It is deny by default: only an allowlist of
presentational elements and attributes survives, and every reference must
point at an `#id` in the same graphic.

It is a fork of [pbcsvgsanitize](https://github.com/privatebychoice/pbcsvgsanitize).
See [NOTICE](NOTICE).

## Installation

```sh
go get github.com/feds01/checkavec
```

Go 1.27 or later. The one dependency is golang.org/x/net, for its HTML parser.

## Use

```go
clean, result, err := checkavec.Sanitise(raw)
if err != nil {
	// Reject the file: it is not an SVG, is malformed, or is too large or deep.
	return err
}

if result.Removed() {
	log.Printf("removed elements=%v attributes=%v", result.RemovedElements, result.RemovedAttributes)
}
```

`WithMaxBytes` and `WithMaxDepth` cap the input (5 MiB and 512 levels by default).

## Inline SVG

An SVG written into an HTML page is read by the browser's HTML parser, not an
XML one, and the two disagree: in HTML, `<![CDATA[` is text inside SVG, `<!-->`
ends a comment, and a `<p>` or `<img>` closes the `<svg>` it appears in. A
sanitiser that reads the markup as XML can pass something the browser reads as
script. `SanitiseInline` parses with
[golang.org/x/net/html](https://pkg.go.dev/golang.org/x/net/html), which builds
the same tree a browser builds, and decides on that tree.

```go
clean, result, err := checkavec.SanitiseInline(markup)
```

The markup must be one `<svg>` element; an XML declaration, DOCTYPE and comments
around it are ignored. Markup that would leave the SVG while it is parsed is an
error. The output is HTML that is also well-formed XML, with the namespaces
declared, so it can be saved as a file as well.

## Policies

A policy is the allowlist: the elements that survive and the attributes they may
keep. `Strict`, the default, reads [allowlist.json](allowlist.json). Pass another
with `WithPolicy`. `ParsePolicy` reads the same JSON form, and `json.Marshal`
writes it, so a sanitiser in another language, such as a DOMPurify config, can
apply the same lists.

```go
policy, err := checkavec.ParsePolicy([]byte(`{"elements": ["svg", "path"], "attributes": ["d", "fill"]}`))
clean, result, err := checkavec.Sanitise(raw, checkavec.WithPolicy(policy))
```

Some rules hold under every policy, and `ParsePolicy` refuses a policy that
lists their names: event handlers and `style` are always dropped, references
survive only as a local `#id`, and `script` and `foreignObject` are never kept.

## Animation

`Animated` is `Strict` with SMIL animation of presentation: `<animate>` and
`<set>` may animate opacity, position, size, colour, stroke, `visibility` and
`display`, and `<animateTransform>` may animate `transform`.

```go
clean, result, err := checkavec.SanitiseInline(markup, checkavec.WithPolicy(checkavec.Animated()))
```

SMIL is out of `Strict` because an animation can change an attribute while the
page runs: `<set attributeName="href" to="javascript:...">` turns a link into
script. Under `Animated`, an animation is kept exactly as written or dropped
whole. It is dropped when

- `attributeName` is not one of its targets, compared exactly: no trimming, no
  change of case;
- it has an `href` or `xlink:href`, so it can only animate its parent;
- `from`, `to`, `by` or `values` holds a colon, `javascript` or `url(`, so no
  URL scheme and no paint server can get in;
- a timing attribute (`dur`, `begin`, `keyTimes`, ...) doesn't match its pattern.

Any other attribute, such as the `attributeType` that export tools add, is
dropped on its own. `<animateMotion>` and `<mpath>` stay out. The rules are in
the `animation` block of [allowlist.json](allowlist.json).

## What Strict removes

- `<script>` and every `on*` event handler
- `<foreignObject>` and `<switch>`, which embed HTML
- `<style>` and the `style` attribute
- SMIL animation (`<animate>`, `<set>`, `<animateTransform>`, `<animateMotion>`);
  `Animated` keeps some
- `<image>`, `<feImage>` and `<a>`
- `<metadata>`, comments, DOCTYPE and processing instructions
- elements and attributes in unknown namespaces
- every `href`, `xlink:href` and `url(...)` that is not a local `#id`

The XML decoder resolves no external entities and fetches no DTDs. A document
that uses a custom entity is rejected.

## Sanitise and isolate

Sanitising is one layer. Inline SVG runs in the page's origin, so a page that
embeds it relies on the sanitiser alone unless its CSP blocks inline script.
Serve untrusted SVG files as `image/svg+xml`, from
another origin where you can, under a restrictive Content-Security-Policy.

## The command

```sh
go run github.com/feds01/checkavec/cmd/checkavec icon.svg        # sanitise a file to stdout
cat icon.svg | go run github.com/feds01/checkavec/cmd/checkavec  # or stdin
go run github.com/feds01/checkavec/cmd/checkavec -report icon.svg # and print what was removed
go run github.com/feds01/checkavec/cmd/checkavec -inline icon.svg # as markup for an HTML page
```

## Testing

`just test` runs the tests. `just fuzz FuzzSanitiseInline 5m` fuzzes the inline
sanitiser: the output must read back through the HTML parser as the same tree,
hold only SVG elements with safe attributes, be well-formed XML, and come out of
a second pass unchanged. `FuzzSanitise` holds the file sanitiser to the same,
through the XML parser. CI fuzzes both on every pull request.

## Licence

Apache-2.0, as the code it is forked from.

# checkavec: guide for contributors and agents

checkavec sanitises untrusted SVG: it keeps an allowlist of presentational
elements and attributes and drops everything else. It is a security library, so
a change that keeps more markup is a security decision: say why it is safe in
the pull request.

## Commands

```sh
just test              # all tests; extra args go to go test
just lint              # golangci-lint, formatters included
just fmt               # format
just fuzz <target> 1m  # fuzz one target, e.g. FuzzSanitise
just vuln              # govulncheck
just run -report x.svg # build the command and run it here
```

## Invariants

- **Deny by default.** A name that is not on the allowlist is dropped.
- **Fail closed.** Input that can't be parsed safely is rejected with an error,
  never passed through or guessed at.
- **Only local references.** `href`, `xlink:href` and `url(...)` survive only as
  `#id`.
- **Parse as the reader will.** A file is parsed as XML, as a browser opens it;
  markup for an HTML page is parsed with the HTML parser, as the page reads it.
  A decision made on another parser's tree is a bypass waiting to happen.
- **Output is deterministic.** The same input gives the same bytes.

## Conventions

- British spelling, in code and docs: sanitise, colour (but `color` where SVG or
  CSS names it).
- Test fixtures are inline strings with placeholder hosts like `evil.example`.
  An input that a fuzz run found goes in `testdata/fuzz` as a regression case.
- Files derived from pbcsvgsanitize keep a header that says so (Apache-2.0, §4(b)).

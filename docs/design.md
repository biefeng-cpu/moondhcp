# Design notes

moonstache is a logic-less template engine for MoonBit, ported from
mustache.js. This note records the module layout and the porting decisions.

## Module layout

```
src/
  lexer.mbt      - scan the template into raw tokens
  parser.mbt     - build the tag syntax tree
  render.mbt     - render the tree against a JSON context
  value.mbt      - minimal JSON value model used as template context
  escape.mbt     - HTML escaping helpers
```

## Porting decisions

1. mustache.js walks the template with JS closures and prototype chains.
   moonstache uses explicit MoonBit enums for tokens and tags instead.
2. Context lookup uses an explicit context stack over a JSON value model,
   replacing JavaScript dynamic property lookup.
3. HTML escaping is done while writing to a `StringBuilder` buffer, which
   keeps rendering allocation-light and WASM-friendly.
4. The official mustache specs test suite is used as the regression target.
   Tests are organized per spec file under `src/` with `_test.mbt` suffix.

## Roadmap

- [x] project skeleton
- [ ] lexer: text / tag tokenization with custom delimiters
- [ ] parser: sections, inverted sections, partials, comments
- [ ] context stack and dotted-name lookup
- [ ] renderer: escaping, raw output, indentation, lambdas
- [ ] mustache specs conformance
- [ ] mooncakes.io release

# moonstache

mustache template engine ported to MoonBit.

A logic-less template engine for MoonBit, ported from
[mustache.js](https://github.com/janl/mustache.js) (MIT).

## Features (planned)

- Variable interpolation `{{name}}`
- Sections `{{#section}}...{{/section}}`
- Inverted sections `{{^section}}...{{/section}}`
- Comments `{{! comment }}`
- Custom delimiters `{{=<% %>=}}`
- Partials
- HTML escaping with triple-stache raw output `{{{raw}}}`
- Mustache specs regression tests

## Status

Work in progress. See [docs/design.md](docs/design.md) for the roadmap.

## License

MIT

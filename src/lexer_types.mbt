///|
/// Token produced by the lexer.
///
/// A template is a flat sequence of Text and Tag tokens; the parser
/// later folds Tag tokens into a section tree.
pub(all) enum Token {
  /// Literal text outside of tags.
  Text(String)
  /// A parsed tag with its type and content, e.g. Section("name").
  Tag(TagType, String)
  /// End-of-template marker kept for internal use.
  Eof
}

///|
/// The type of a mustache tag.
pub(all) enum TagType {
  /// `{{name}}` - interpolate with HTML escaping.
  Variable
  /// `{{{name}}}` or `{{&name}}` - interpolate raw.
  RawVariable
  /// `{{#name}}` - section start.
  Section
  /// `{{/name}}` - section end.
  SectionEnd
  /// `{{^name}}` - inverted section start.
  InvertedSection
  /// `{{!comment}}`.
  Comment
  /// `{{>partial}}`.
  Partial
  /// `{{=a b=}}` - change delimiters.
  Delimiters
}

///|
/// Return a human readable name for a tag type.
pub fn tag_type_name(t : TagType) -> String {
  match t {
    Variable => "variable"
    RawVariable => "raw"
    Section => "section"
    SectionEnd => "close"
    InvertedSection => "inverted"
    Comment => "comment"
    Partial => "partial"
    Delimiters => "delimiters"
  }
}

///|
///|

///|

///|
/// Scanner that turns a template string into a flat token list.
///
/// The lexer knows the current open/close delimiters (default `{{` and
/// `}}`) and switches them when it sees a `{{=a b=}}` tag.
pub struct Lexer {
  priv src : String
  priv mut open : String
  priv mut close : String
  priv mut pos : Int
}

///|
/// Create a lexer with the default `{{` `}}` delimiters.
pub fn Lexer::new(src : String) -> Lexer {
  { src, open: "{{", close: "}}", pos: 0 }
}

///|
/// Create a lexer with custom delimiters.
pub fn Lexer::with_delimiters(src : String, open : String, close : String) -> Lexer {
  { src, open, close, pos: 0 }
}

///|
/// Lex the whole template into tokens. Raises [Failure] when the
/// template ends inside an unterminated tag.
pub fn Lexer::run(self : Lexer) -> Array[Token] raise Failure {
  let tokens : Array[Token] = []
  let mut text_start = self.pos
  while self.pos < self.src.length() {
    if self.matches(self.open) {
      if self.pos > text_start {
        tokens.push(Text(self.src[text_start:self.pos].to_string()))
      }
      self.pos = self.pos + self.open.length()
      // A delimiters tag changes the delimiters and emits no token.
      match self.read_tag() {
        Some(t) => tokens.push(t)
        None => ()
      }
      text_start = self.pos
    } else {
      self.pos = self.pos + 1
    }
  }
  if self.pos > text_start {
    tokens.push(Text(self.src[text_start:self.pos].to_string()))
  }
  tokens
}

///|
/// Check whether the source at the current position starts with `s`.
fn Lexer::matches(self : Lexer, s : String) -> Bool {
  self.matches_at(self.pos, s)
}

///|
/// Check whether the source at position `at` starts with `s`.
fn Lexer::matches_at(self : Lexer, at : Int, s : String) -> Bool {
  if at + s.length() > self.src.length() {
    return false
  }
  self.src[at:at + s.length()].to_string() == s
}

///|
/// Read one tag after the opening delimiter has been consumed.
/// Returns None when the tag is a delimiters switch (already applied).
fn Lexer::read_tag(self : Lexer) -> Token? raise Failure {
  // Triple-stache: raw output `{{{name}}}`.
  if self.src[self.pos] == '{' {
    self.pos = self.pos + 1
    let mut end = self.pos
    while end < self.src.length() && !self.matches_at(end, self.close + "}") {
      end = end + 1
    }
    if end >= self.src.length() {
      raise Failure("unterminated triple-stache tag")
    }
    let name = self.src[self.pos:end].to_owned()
    self.pos = end + self.close.length() + 1
    return Some(Tag(RawVariable, name.trim_space().to_owned()))
  }
  let name = self.read_until_close().trim_space().to_owned()
  if name == "" {
    return Some(Tag(Comment, ""))
  }
  let first = name.get_char(0).unwrap()
  if first == '!' {
    return Some(Tag(Comment, name[1:].trim_space().to_owned()))
  }
  if first == '&' {
    return Some(Tag(RawVariable, name[1:].trim_space().to_owned()))
  }
  if first == '#' {
    return Some(Tag(Section, name[1:].trim_space().to_owned()))
  }
  if first == '/' {
    return Some(Tag(SectionEnd, name[1:].trim_space().to_owned()))
  }
  if first == '^' {
    return Some(Tag(InvertedSection, name[1:].trim_space().to_owned()))
  }
  if first == '>' {
    return Some(Tag(Partial, name[1:].trim_space().to_owned()))
  }
  if first == '=' {
    // `{{=<% %>=}}` : strip leading '=' and trailing '='.
    let inner = if name.has_suffix("=") {
      name[1:name.length() - 1].trim_space().to_owned()
    } else {
      name[1:].to_owned()
    }
    let parts : Array[String] = []
    for p in inner.split(" ") {
      let p = p.trim_space().to_owned().to_string()
      if p != "" {
        parts.push(p)
      }
    }
    if parts.length() != 2 {
      raise Failure("invalid delimiter change: \{name}")
    }
    self.open = parts[0]
    self.close = parts[1]
    return None
  }
  Some(Tag(Variable, name))
}

///|
/// Consume source until the closing delimiter; returns the tag content.
fn Lexer::read_until_close(self : Lexer) -> String raise Failure {
  let mut end = self.pos
  while end < self.src.length() && !self.matches_at(end, self.close) {
    end = end + 1
  }
  if end >= self.src.length() {
    raise Failure("unterminated tag: missing \{self.close}")
  }
  let content = self.src[self.pos:end].to_string()
  self.pos = end + self.close.length()
  content
}

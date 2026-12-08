test "lex plain text" {
  let tokens = @src.Lexer::new("hello world").run()
  guard tokens.length() == 1
  guard tokens[0] is @src.Text("hello world")
}

test "lex variable tag" {
  let tokens = @src.Lexer::new("hi {{name}}!").run()
  guard tokens.length() == 3
  guard tokens[0] is @src.Text("hi ")
  guard tokens[1] is @src.Tag(@src.Variable, "name")
  guard tokens[2] is @src.Text("!")
}

test "lex all tag kinds" {
  let tokens = @src.Lexer::new("{{&raw}}{{!note}}{{#sec}}{{/sec}}{{^inv}}{{>part}}{{v}}").run()
  guard tokens.length() == 7
  guard tokens[0] is @src.Tag(@src.RawVariable, "raw")
  guard tokens[1] is @src.Tag(@src.Comment, "note")
  guard tokens[2] is @src.Tag(@src.Section, "sec")
  guard tokens[3] is @src.Tag(@src.SectionEnd, "sec")
  guard tokens[4] is @src.Tag(@src.InvertedSection, "inv")
  guard tokens[5] is @src.Tag(@src.Partial, "part")
  guard tokens[6] is @src.Tag(@src.Variable, "v")
}

test "triple stache is raw" {
  let tokens = @src.Lexer::new("{{{name}}}").run()
  guard tokens.length() == 1
  guard tokens[0] is @src.Tag(@src.RawVariable, "name")
}

test "custom delimiters" {
  let tokens = @src.Lexer::new("a {{=<% %>=}} b <%name%> c").run()
  guard tokens.length() == 4
  guard tokens[0] is @src.Text("a ")
  guard tokens[1] is @src.Text(" b ")
  guard tokens[2] is @src.Tag(@src.Variable, "name")
  guard tokens[3] is @src.Text(" c")
}

test "unterminated tag raises" {
  try {
    ignore(@src.Lexer::new("oops {{name").run())
    fail("should have raised")
  } catch {
    _ => ()
  }
}

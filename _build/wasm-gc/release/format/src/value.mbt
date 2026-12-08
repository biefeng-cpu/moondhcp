///|
/// Minimal JSON-like value model used as template context.
///
/// This replaces JavaScript's dynamic property lookup in mustache.js:
/// template data is passed as an explicit `Value` tree.
pub enum Value {
  Str(String)
  Bool(Bool)
  Int(Int32)
  Double(Double)
  Null
  /// A list value; sections iterate over list items.
  List(Array[Value])
  /// An object value; dotted names resolve through objects.
  Obj(Map[String, Value])
  /// A lambda: a function from rendered input to rendered output.
  Lambda((String) -> String)
}

///|
/// Look up a key in an object value.
pub fn Obj::get(self : Value, key : String) -> Value? {
  match self {
    Obj(map) => map.get(key)
    _ => None
  }
}

///|
/// Resolve a dotted name like "a.b.c" against a root value.
pub fn lookup_dotted(root : Value, path : String) -> Value? {
  let parts = path.split(".")
  let mut current = Some(root)
  for part in parts {
    match current {
      Some(Obj(_)) => current = current.unwrap().get(part)
      _ => return None
    }
  }
  current
}

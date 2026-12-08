test "value lookup basic" {
  let map : Map[String, Value] = Map::from([("name", Str("moon"))])
  let v : Value = Obj(map)
  assert_eq!(v.get("name"), Some(Str("moon")))
  assert_eq!(v.get("missing"), None)
}

test "dotted lookup" {
  let inner : Map[String, Value] = Map::from([("b", Str("deep"))])
  let outer : Map[String, Value] = Map::from([("a", Obj(inner))])
  let root : Value = Obj(outer)
  assert_eq!(lookup_dotted(root, "a.b"), Some(Str("deep")))
  assert_eq!(lookup_dotted(root, "a.x"), None)
}

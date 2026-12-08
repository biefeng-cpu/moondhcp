test "value get basic" {
  let map : Map[String, @src.Value] = Map::of([("name", @src.Str("moon"))])
  let v : @src.Value = @src.Obj(map)
  guard v.get("name") is Some(@src.Str("moon"))
  guard v.get("missing") is None
}

test "dotted lookup" {
  let inner : Map[String, @src.Value] = Map::of([("b", @src.Str("deep"))])
  let outer : Map[String, @src.Value] = Map::of([("a", @src.Obj(inner))])
  let root : @src.Value = @src.Obj(outer)
  guard @src.lookup_dotted(root, "a.b") is Some(@src.Str("deep"))
  guard @src.lookup_dotted(root, "a.x") is None
}

from app import storage


def test_partition_path():
    path = storage.partition_path("raw", "kev", "2026-12-04", "catalog.json")
    assert path == "raw/kev/dt=2026-12-04/catalog.json"


def test_jsonl_roundtrip_keeps_korean():
    items = [{"name": "한글 이름", "n": 1}, {"name": "b", "n": 2}]
    storage.write_jsonl("clean/kev/dt=2026-12-04/items.jsonl", items)
    assert storage.read_jsonl("clean/kev/dt=2026-12-04/items.jsonl") == items


def test_empty_jsonl_reads_back_as_empty_list():
    storage.write_jsonl("clean/kev/dt=2026-12-04/items.jsonl", [])
    assert storage.read_jsonl("clean/kev/dt=2026-12-04/items.jsonl") == []


def test_write_overwrites_same_path():
    storage.write_json("a/b.json", {"v": 1})
    storage.write_json("a/b.json", {"v": 2})
    assert storage.read_json("a/b.json") == {"v": 2}


def test_no_temp_file_is_left_behind():
    storage.write_text("x/y.txt", "hi")
    names = [p.name for p in (storage.data_root() / "x").iterdir()]
    assert names == ["y.txt"]

"""파일 저장 계층.

DATA_ROOT 환경변수가 가리키는 폴더 아래에 파일을 쓰고 읽는다.
지금은 로컬 폴더이고, 나중에 S3로 바꿀 때 이 파일만 고친다.
"""

import json
import os
from pathlib import Path


def data_root():
    """저장 기준 폴더. 환경변수 DATA_ROOT가 없으면 ./data."""
    return Path(os.environ.get("DATA_ROOT", "data"))


def partition_path(layer, source, dt, filename):
    """저장 경로를 만든다. 예: raw/kev/dt=2026-12-04/catalog.json"""
    return f"{layer}/{source}/dt={dt}/{filename}"


def write_text(relative_path, text):
    """파일을 쓴다. 같은 경로가 있으면 덮어쓴다."""
    path = data_root() / relative_path
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(path)  # 다 쓴 뒤에 바꿔치기해서 쓰다 만 파일이 남지 않게 한다


def write_bytes(relative_path, data):
    """바이너리 파일(이미지 등)을 쓴다. 같은 경로가 있으면 덮어쓴다."""
    path = data_root() / relative_path
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_bytes(data)
    tmp.replace(path)


def read_text(relative_path):
    return (data_root() / relative_path).read_text(encoding="utf-8")


def write_json(relative_path, data):
    write_text(relative_path, json.dumps(data, ensure_ascii=False))


def read_json(relative_path):
    return json.loads(read_text(relative_path))


def write_jsonl(relative_path, items):
    """항목 하나를 한 줄로 쓴다 (JSON Lines)."""
    lines = "".join(json.dumps(item, ensure_ascii=False) + "\n" for item in items)
    write_text(relative_path, lines)


def read_jsonl(relative_path):
    text = read_text(relative_path)
    return [json.loads(line) for line in text.splitlines() if line.strip()]

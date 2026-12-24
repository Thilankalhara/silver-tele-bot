from pathlib import Path
import sys
import types

sys.path.insert(0, str(Path(__file__).parent.parent / "app"))

from core import Database


class FakeCursor:
    rowcount = 1

    def __init__(self, query):
        self.query = query

    def fetchone(self):
        if "RETURNING id" in self.query:
            return {"id": 42}
        return None

    def fetchall(self):
        return []


class FakeConnection:
    def __init__(self):
        self.queries = []
        self.commits = 0

    def execute(self, query, params=()):
        self.queries.append((query, params))
        return FakeCursor(query)

    def commit(self):
        self.commits += 1


def test_postgres_database_uses_persistent_sql_backend(tmp_path, monkeypatch):
    connection = FakeConnection()
    connect_args = {}
    psycopg = types.ModuleType("psycopg")
    psycopg.connect = lambda url, **kwargs: (
        connect_args.update(url=url, **kwargs) or connection
    )
    rows = types.ModuleType("psycopg.rows")
    rows.dict_row = object()
    monkeypatch.setitem(sys.modules, "psycopg", psycopg)
    monkeypatch.setitem(sys.modules, "psycopg.rows", rows)

    db = Database(tmp_path / "unused.db", "postgres://user:pass@db.example/app")

    assert connect_args["url"] == "postgresql://user:pass@db.example/app"
    assert any("BIGSERIAL PRIMARY KEY" in query for query, _ in connection.queries)
    assert db.create_file("archive.zip", "https://example.test/archive.zip") == 42
    db.add_part(42, 0, "archive.part001", 7, "sha")
    db.create_session("session-hash", 123, 456)

    insert_queries = [query for query, _ in connection.queries]
    assert any("RETURNING id" in query and "%s" in query for query in insert_queries)
    assert any("ON CONFLICT(file_id, idx) DO UPDATE" in query for query in insert_queries)
    assert any("ON CONFLICT(token_hash) DO UPDATE" in query for query in insert_queries)
    assert all("?" not in query for query in insert_queries)

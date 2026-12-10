from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect

import app.models  # noqa: F401
from app.core.config import get_settings
from app.db.base import Base

ROOT = Path(__file__).resolve().parents[2]


def describe(engine) -> dict[str, dict]:
    inspector = inspect(engine)
    return {
        table: {
            "columns": {
                column["name"]: (column["nullable"], column["default"] is not None)
                for column in inspector.get_columns(table)
            },
            "indexes": sorted(
                (index["name"], tuple(index["column_names"]), bool(index["unique"]))
                for index in inspector.get_indexes(table)
            ),
            "foreign_keys": sorted(
                (tuple(fk["constrained_columns"]), fk["referred_table"])
                for fk in inspector.get_foreign_keys(table)
            ),
        }
        for table in sorted(inspector.get_table_names())
        if table != "alembic_version"
    }


@pytest.fixture
def migrated_url(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> str:
    url = f"sqlite+aiosqlite:///{tmp_path / 'migrated.db'}"
    monkeypatch.setenv("DATABASE_URL", url)
    get_settings.cache_clear()
    yield url
    get_settings.cache_clear()


def test_migration_matches_metadata(migrated_url: str, tmp_path: Path):
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(ROOT / "migrations"))
    command.upgrade(config, "head")

    expected = create_engine(f"sqlite:///{tmp_path / 'metadata.db'}")
    Base.metadata.create_all(expected)
    migrated = create_engine(migrated_url.replace("+aiosqlite", ""))
    assert describe(migrated) == describe(expected)

import importlib


def test_package_importable() -> None:
    mod = importlib.import_module('migrationguard')
    assert mod is not None

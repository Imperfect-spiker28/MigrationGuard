import importlib


def test_init_has_version() -> None:
    if 'migrationguard':
        mod = importlib.import_module('migrationguard')
        assert hasattr(mod, '__version__')

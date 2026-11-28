"""Tests for code_freshness.py: outdated modules are loaded again."""

import importlib
import sys
import uuid

import pytest

import code_freshness


@pytest.fixture
def package(tmp_path, monkeypatch):
    """A small package on disk with one module. Returns its name and its folder."""
    name = f"freshness_{uuid.uuid4().hex[:8]}"
    folder = tmp_path / name
    folder.mkdir()
    (folder / "__init__.py").write_text("")
    (folder / "part.py").write_text("VALUE = 1\n")
    monkeypatch.syspath_prepend(str(tmp_path))
    # The function under test may drop this helper module from memory. It is put back.
    monkeypatch.setitem(sys.modules, "code_freshness", code_freshness)
    yield name, folder
    for loaded in [key for key in sys.modules if key == name or key.startswith(f"{name}.")]:
        del sys.modules[loaded]


def value_of(name: str) -> int:
    return importlib.import_module(f"{name}.part").VALUE


def test_a_package_that_is_not_loaded_yet_is_loaded_and_noted(package):
    name, folder = package

    assert code_freshness.forget_outdated_modules(name, folder) is False
    assert name in sys.modules
    assert code_freshness.forget_outdated_modules(name, folder) is False  # the note matches


def test_nothing_is_dropped_while_the_files_stay_the_same(package):
    name, folder = package
    code_freshness.forget_outdated_modules(name, folder)
    part = importlib.import_module(f"{name}.part")

    assert code_freshness.forget_outdated_modules(name, folder) is False
    assert sys.modules[f"{name}.part"] is part


def test_a_changed_file_makes_the_package_load_again(package):
    name, folder = package
    code_freshness.forget_outdated_modules(name, folder)
    assert value_of(name) == 1

    (folder / "part.py").write_text("VALUE = 22  # changed\n")

    assert code_freshness.forget_outdated_modules(name, folder) is True
    assert value_of(name) == 22
    assert code_freshness.forget_outdated_modules(name, folder) is False  # only once


def test_a_new_file_also_counts_as_a_change(package):
    name, folder = package
    code_freshness.forget_outdated_modules(name, folder)

    (folder / "extra.py").write_text("NEW = True\n")

    assert code_freshness.forget_outdated_modules(name, folder) is True


def test_a_package_loaded_without_a_note_is_loaded_again(package):
    """The state of the deployed app after an update that nobody was connected for."""
    name, folder = package
    old_part = importlib.import_module(f"{name}.part")  # loaded by code without this check
    (folder / "part.py").write_text("VALUE = 333  # the update\n")

    assert code_freshness.forget_outdated_modules(name, folder) is True
    assert value_of(name) == 333
    assert sys.modules[f"{name}.part"] is not old_part


def test_dropping_a_package_also_drops_this_helper_so_its_new_version_is_used(package):
    name, folder = package
    importlib.import_module(name)  # loaded without a note

    assert code_freshness.forget_outdated_modules(name, folder) is True
    assert "code_freshness" not in sys.modules


def test_a_trusted_package_stays_in_memory(package):
    name, folder = package
    part = importlib.import_module(f"{name}.part")

    code_freshness.trust_loaded_modules(name, folder)

    assert code_freshness.forget_outdated_modules(name, folder) is False
    assert sys.modules[f"{name}.part"] is part


def test_the_real_package_is_trusted_during_the_tests():
    """The test setup notes the loaded package, so running app.py in a test drops nothing."""
    from opspilot import config

    folder = config.PROJECT_ROOT / "opspilot"

    assert code_freshness.forget_outdated_modules("opspilot", folder) is False

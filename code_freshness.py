"""Make a running app load its own code again after the files on disk changed.

Why this exists. Streamlit reads ``app.py`` from disk when a visitor arrives,
but Python keeps every imported module in memory. A hosted app is updated by
replacing the files while the server keeps running. Streamlit only watches the
files while a visitor is connected. If the files are replaced while nobody is
connected, the next visitor gets the new ``app.py`` together with the old
modules in memory. The app then fails with an ImportError as soon as ``app.py``
asks for a name that only the new code has. This happened on the deployed app
(decision 52 in DECISIONS.md).

What it does. ``app.py`` calls ``forget_outdated_modules`` on every run, before
it imports anything from the package. The function compares the source files
of the package on disk with a note that it left on the package when it was
loaded. If they differ, or if there is no note at all, it removes the package
from Python's list of loaded modules, so that the imports that follow load the
files that are on disk now.

This file is on purpose not part of the ``opspilot`` package: it has to work
when that package is the outdated one.
"""

import importlib
import sys
import threading
from pathlib import Path

# One entry per source file: its path, its size and the time of its last change.
Fingerprint = tuple[tuple[str, int, int], ...]

_NOTE = "loaded_from_files"  # the name of the note that is left on the loaded package
_LOCK = threading.Lock()  # two visitors can run app.py at the same moment


def source_fingerprint(package_dir: Path) -> Fingerprint:
    """Describe the source files of a package as they are on disk right now.

    This file is part of the description too, so that a new version of it is
    also loaded after an update.
    """
    files = sorted([*package_dir.resolve().rglob("*.py"), Path(__file__).resolve()])
    entries = []
    for path in files:
        facts = path.stat()
        entries.append((str(path), facts.st_size, facts.st_mtime_ns))
    return tuple(entries)


def forget_outdated_modules(package_name: str, package_dir: Path) -> bool:
    """Drop a package from memory when its files changed since it was loaded.

    Args:
        package_name: the name used in import statements, for example "opspilot".
        package_dir: the folder that holds the source files of the package.

    Returns:
        True when the package was dropped. The imports that follow then load
        the files that are on disk now.
    """
    with _LOCK:
        on_disk = source_fingerprint(package_dir)
        loaded = sys.modules.get(package_name)
        # A package without a note was loaded by code that does not know this
        # check, so nobody can say that it matches the files. It is loaded again.
        outdated = loaded is not None and getattr(loaded, _NOTE, None) != on_disk
        if outdated:
            for name in list(sys.modules):
                if name == package_name or name.startswith(f"{package_name}."):
                    del sys.modules[name]
            # This module is dropped too, so its own new version is used next time.
            sys.modules.pop(__name__, None)
        package = importlib.import_module(package_name)
        setattr(package, _NOTE, on_disk)
        return outdated


def trust_loaded_modules(package_name: str, package_dir: Path) -> None:
    """Note that the package in memory matches the files on disk.

    The test suite calls this once. Its package is loaded by pytest, without a
    note, and must stay in memory while the tests run ``app.py``.
    """
    package = importlib.import_module(package_name)
    setattr(package, _NOTE, source_fingerprint(package_dir))

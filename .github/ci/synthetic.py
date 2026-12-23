"""CI entry point. Provider login and delivery never use external addresses."""
from pathlib import Path
import os
import socket
import sys
import unittest


def main() -> int:
    if sys.version_info[:2] != (3, 12):
        raise SystemExit("CI requires Python 3.12")
    if not hasattr(os, "geteuid") or os.geteuid() == 0:
        raise SystemExit("Refusing to run project tests as root")
    if {name for _, name in socket.if_nameindex()} != {"lo"}:
        raise SystemExit("Tests must run in a namespace containing only loopback")
    # The wire suite would otherwise treat a missing optional dependency as a skip.
    from cryptography import x509  # noqa: F401

    root = Path(__file__).resolve().parents[2]
    os.chdir(root)
    sys.path.insert(0, str(root))
    suite = unittest.defaultTestLoader.discover(str(root), pattern="test_*.py")
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.testsRun and result.wasSuccessful() and not result.skipped else 1


if __name__ == "__main__":
    sys.exit(main())

"""Run offline crypto and accounting scenarios with no operator account."""
import os
import sys
import tempfile
import unittest
from pathlib import Path


def deny_network(event, args):
    if event in {"socket.connect", "socket.sendto", "socket.getaddrinfo"}:
        raise PermissionError("offline scenarios only")


def main():
    root = Path(__file__).resolve().parent
    os.chdir(root)
    sys.addaudithook(deny_network)
    sys.path.insert(0, str(root / "scenarios"))
    with tempfile.TemporaryDirectory() as folder:
        os.environ.update(HOME=folder, TMPDIR=folder)
        from test_end497 import End497
        from test_rebalance import RebalanceFeasibility
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(End497)
        if suite.countTestCases() != 14:
            raise RuntimeError("incomplete journey suite")
        suite.addTests(unittest.defaultTestLoader.loadTestsFromTestCase(RebalanceFeasibility))
        from test_fd import FinanceJourney
        suite.addTests(unittest.defaultTestLoader.loadTestsFromTestCase(FinanceJourney))
        if suite.countTestCases() != 27:
            raise RuntimeError("incomplete portfolio or top-up scenarios")
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        return int(not result.wasSuccessful() or bool(result.skipped))


if __name__ == "__main__":
    raise SystemExit(main())

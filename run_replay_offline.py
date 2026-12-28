"""Run the historical demo in one bounded, offline interpreter (Linux)."""
import argparse
import json
import os
from pathlib import Path
import resource
import sys
import unittest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=('tests', 'json', 'text'))
    args = parser.parse_args()
    root = Path(__file__).resolve().parent
    home = Path(os.environ['HOME']).resolve()
    if home == Path.home() and not (home / '.replay-disposable-home').is_file():
        parser.error('HOME must contain an empty .replay-disposable-home marker')
    if home == root or root in home.parents:
        parser.error('use a disposable HOME outside the repository')
    info = dict(line.split(':', 1) for line in Path('/proc/meminfo').read_text().splitlines())
    available = int(info['MemAvailable'].split()[0]) * 1024
    # Admission includes the entire process cap in addition to the reserve.
    cap = 300 * 1024 * 1024
    if available < 1024 ** 3 + cap:
        parser.error('less than 1 GiB reserve plus process cap')
    cg = next((line.split(':', 2)[2] for line in Path('/proc/self/cgroup').read_text().splitlines()
               if line.startswith('0::')), None)
    if cg:
        group = Path('/sys/fs/cgroup') / cg.lstrip('/')
        limit = (group / 'memory.max').read_text().strip()
        if limit != 'max':
            headroom = int(limit) - int((group / 'memory.current').read_text())
            if headroom < 1024 ** 3 + cap:
                parser.error('cgroup reserve below 1 GiB plus process cap')
    resource.setrlimit(resource.RLIMIT_AS, (cap, cap))
    resource.setrlimit(resource.RLIMIT_CPU, (120, 120))
    sys.dont_write_bytecode = True
    os.chdir(root)
    sys.path.insert(0, str(root))

    def audit(event, values):
        if event.startswith('socket.') or event in ('subprocess.Popen', 'os.system', 'os.exec', 'os.fork', 'os.posix_spawn'):
            raise PermissionError('offline replay: network and child processes forbidden')
        if event == 'open':
            path, mode, flags = values
            if isinstance(path, (str, bytes)):
                target = Path(os.fsdecode(path)).resolve()
                if target.name.startswith('.env') or target.suffix in ('.sqlite', '.db', '.key', '.pem'):
                    raise PermissionError('private state forbidden')
                write = (isinstance(mode, str) and any(x in mode for x in 'wax+')) or (flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC))
                if write:
                    raise PermissionError('offline replay: file writes forbidden')

    sys.addaudithook(audit)
    if args.mode == 'tests':
        import socket

        class Guard(unittest.TestCase):
            def test_guard_rejects_network_and_writes(self):
                with self.assertRaises(PermissionError):
                    socket.socket()
                with self.assertRaises(PermissionError):
                    (home / 'forbidden-write').open('x')

        suite = unittest.defaultTestLoader.loadTestsFromNames([
            'test_contest_demo', 'test_active', 'test_adaptive', 'test_public_replay'])
        suite.addTests(unittest.defaultTestLoader.loadTestsFromTestCase(Guard))
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        raise SystemExit(not result.wasSuccessful())
    import contest_demo
    report = contest_demo.build_report()
    print(json.dumps(report, ensure_ascii=False, sort_keys=True) if args.mode == 'json' else contest_demo.render(report))


if __name__ == '__main__':
    main()

#!/usr/bin/env python3
"""Runs the real binary on the generated captures.

usage: integration.py BINARY PCAP_DIR [--update]

Golden cases compare stdout and stderr with tests/expected/NAME.{out,err}.
--update rewrites those files: read the diff before committing it.
"""

import json
import os
import subprocess
import sys

EXPECTED = os.path.join(os.path.dirname(os.path.abspath(__file__)), "expected")

# name: (exit code, arguments; "@x" stands for the capture x.pcap)
GOLDEN = {
    "basic": (0, ["-r", "@valid_basic"]),
    "basic_json": (0, ["-r", "@valid_basic", "--json"]),
    "basic_hexdump": (0, ["-r", "@valid_basic", "-x", "-c", "6"]),
    "vlan": (0, ["-r", "@valid_vlan"]),
    "vlan_json": (0, ["-r", "@valid_vlan", "--json"]),
    "ipv4": (0, ["-r", "@valid_ipv4"]),
    "ipv4_json": (0, ["-r", "@valid_ipv4", "--json"]),
    "ipv6": (0, ["-r", "@valid_ipv6"]),
    "sll": (0, ["-r", "@valid_sll"]),
    "sll2": (0, ["-r", "@valid_sll2"]),
    "raw": (0, ["-r", "@valid_raw"]),
    "malformed": (0, ["-r", "@malformed"]),
    "malformed_json": (0, ["-r", "@malformed", "--json"]),
    "malformed_raw": (0, ["-r", "@malformed_raw"]),
    "truncated": (0, ["-r", "@truncated"]),
    "empty": (0, ["-r", "@empty"]),
    "unsupported_link": (1, ["-r", "@unsupported_link"]),
}


class Suite:
    def __init__(self, binary, pcap_dir, update):
        self.binary, self.pcap_dir, self.update = binary, pcap_dir, update
        self.checks = self.failures = 0

    def path(self, name):
        return os.path.join(self.pcap_dir, name + ".pcap")

    def run(self, args, **kw):
        args = [self.path(a[1:]) if a.startswith("@") else a for a in args]
        kw.setdefault("stdout", subprocess.PIPE)
        return subprocess.run([self.binary, *args], stderr=subprocess.PIPE, timeout=60, **kw)

    def check(self, name, ok, detail=""):
        self.checks += 1
        if not ok:
            self.failures += 1
            print(f"FAIL {name}\n{detail}", file=sys.stderr)

    def golden(self, name, code, args):
        result = self.run(args)
        self.check(f"{name}: exit code", result.returncode == code,
                   f"expected {code}, got {result.returncode}\n{result.stderr.decode()}")
        for suffix, actual in ((".out", result.stdout), (".err", result.stderr)):
            path = os.path.join(EXPECTED, name + suffix)
            if self.update:
                with open(path, "wb") as f:
                    f.write(actual)
            with open(path, "rb") as f:
                expected = f.read()
            self.check(f"{name}{suffix}", actual == expected,
                       f"--- expected\n{expected.decode()}--- actual\n{actual.decode()}")
        if "--json" in args:
            self.check_json(name, result.stdout)

    def check_json(self, name, output):
        try:
            objects = [json.loads(line) for line in output.splitlines()]
            self.check(f"{name}: typed objects", all("type" in o for o in objects))
        except ValueError as error:
            self.check(f"{name}: valid JSON", False, str(error))


def test_errors(suite):
    missing = suite.run(["-r", "/nonexistent.pcap"])
    suite.check("missing file", missing.returncode == 1 and b"nonexistent" in missing.stderr)
    # These two messages come from libpcap and change between versions: no golden file.
    cut = suite.run(["-r", "@cut_file"])
    suite.check("cut file: reports what it read", cut.returncode == 1 and
                cut.stdout.count(b"\n") == 17 and b"17 packets read" in cut.stderr and
                b"pktscope: capture stopped" in cut.stderr, cut.stderr.decode())
    garbage = suite.run(["-r", "@not_a_pcap"])
    suite.check("not a pcap", garbage.returncode == 1 and b"cannot read" in garbage.stderr)
    usage = suite.run(["--bogus"])
    suite.check("usage error", usage.returncode == 2 and usage.stdout == b"")
    with open("/dev/full", "wb") as full:
        result = suite.run(["-r", "@valid_basic"], stdout=full)
    suite.check("full disk", result.returncode == 1 and b"cannot write" in result.stderr,
                result.stderr.decode())


def test_stdin(suite):
    with open(suite.path("valid_basic"), "rb") as f:
        piped = suite.run(["-r", "-"], stdin=f)
    direct = suite.run(["-r", "@valid_basic"])
    suite.check("read from stdin", piped.stdout == direct.stdout and piped.returncode == 0)


def main(argv):
    if len(argv) not in (3, 4) or (len(argv) == 4 and argv[3] != "--update"):
        sys.stderr.write(__doc__)
        return 2
    suite = Suite(os.path.abspath(argv[1]), argv[2], update=len(argv) == 4)
    os.makedirs(EXPECTED, exist_ok=True)
    for name, (code, args) in GOLDEN.items():
        suite.golden(name, code, args)
    for test in [value for key, value in globals().items() if key.startswith("test_")]:
        test(suite)
    print(f"{'integration':<14} {suite.checks} checks, {suite.failures} failures")
    return 1 if suite.failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

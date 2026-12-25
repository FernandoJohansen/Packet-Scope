#!/usr/bin/env python3
"""Runs the real binary on the generated captures.

usage: integration.py BINARY PCAP_DIR [--update]

Golden cases compare stdout and stderr with tests/expected/NAME.{out,err}.
--update rewrites those files: read the diff before committing it.
"""

import json
import os
import signal
import subprocess
import sys
import tempfile
import time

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
    "dns": (0, ["-r", "@valid_dns", "--dns"]),
    "dns_json": (0, ["-r", "@valid_dns", "--dns", "--json"]),
    "dns_malformed": (0, ["-r", "@dns_malformed", "--dns"]),
    "dns_malformed_json": (0, ["-r", "@dns_malformed", "--dns", "--json"]),
    "dns_cut": (0, ["-r", "@dns_cut", "--dns"]),
    "flows": (0, ["-r", "@flows", "--flows"]),
    "flows_json": (0, ["-r", "@flows", "--flows", "--json"]),
    "flows_none": (0, ["-r", "@empty", "--flows"]),
    "scan": (0, ["-r", "@scan", "--detect"]),
    "scan_json": (0, ["-r", "@scan", "--detect", "--json"]),
    "scan_19": (0, ["-r", "@scan_19", "--detect"]),
    "scan_19_tuned": (0, ["-r", "@scan_19", "--detect", "--scan-ports", "19"]),
    "scan_20": (0, ["-r", "@scan_20", "--detect"]),
    "scan_slow": (0, ["-r", "@scan_slow", "--detect"]),
    "scan_slow_tuned": (0, ["-r", "@scan_slow", "--detect", "--scan-window", "20"]),
    "scan_ipv6": (0, ["-r", "@scan_ipv6", "--detect"]),
    "scan_none": (0, ["-r", "@scan_none", "--detect"]),
    "all_views_json": (0, ["-r", "@valid_dns", "--detect", "--flows", "--dns", "--json"]),
    "filter": (0, ["-r", "@valid_basic", "-f", "udp or icmp"]),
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
        listing = suite.run(["-l"], stdout=full)
    suite.check("full disk", result.returncode == 1 and b"cannot write" in result.stderr,
                result.stderr.decode())
    suite.check("full disk with -l", listing.returncode == 1 and
                b"cannot write" in listing.stderr, listing.stderr.decode())


def test_stdin(suite):
    with open(suite.path("valid_basic"), "rb") as f:
        piped = suite.run(["-r", "-"], stdin=f)
    direct = suite.run(["-r", "@valid_basic"])
    suite.check("read from stdin", piped.stdout == direct.stdout and piped.returncode == 0)


def test_filter(suite):
    bad = suite.run(["-r", "@valid_basic", "-f", "tcp prot 1"])
    suite.check("bad filter", bad.returncode == 1 and b"bad filter" in bad.stderr)


def test_order_ignores_seed(suite):
    outputs = {suite.run(["-r", "@flows", "--flows"]).stdout for _ in range(10)}
    suite.check("--flows is deterministic", len(outputs) == 1)


def test_save(suite):
    with tempfile.TemporaryDirectory() as directory:
        saved = os.path.join(directory, "saved.pcap")
        first = suite.run(["-r", "@valid_basic", "-f", "tcp", "-w", saved])
        again = suite.run(["-r", saved])
        suite.check("saved file reads back the same",
                    first.returncode == 0 and first.stdout == again.stdout and first.stdout != b"")

        with open(saved, "rb") as f:
            before = f.read()
        os.symlink(saved, saved + ".link")
        clash = suite.run(["-r", saved, "-w", saved + ".link"])
        with open(saved, "rb") as f:
            after = f.read()
        suite.check("input is never overwritten", clash.returncode == 1 and before == after)
    full = suite.run(["-r", "@valid_basic", "-w", "/dev/full"])
    suite.check("full disk with -w", full.returncode == 1, full.stderr.decode())


def test_corrupted_traffic(suite):
    """The whole program against damaged packets, in every view."""
    views = [[], ["-x"], ["--dns"], ["--flows"], ["--detect", "--scan-ports", "3"],
             ["--json"], ["--dns", "--flows", "--detect", "--scan-ports", "3", "--json"]]
    for view in views:
        name = "corrupted " + " ".join(view)
        result = suite.run(["-r", "@corrupted", *view])
        suite.check(name, result.returncode == 0 and b"3000 packets read" in result.stderr,
                    result.stderr.decode())
        text = result.stdout + result.stderr
        suite.check(f"{name}: only printable ASCII",
                    all(b == 0x0A or 0x20 <= b <= 0x7E for b in text))
        if "--json" in view:
            suite.check_json(name, result.stdout)


def wait_for_handler(pid, signum):
    """Waits until the process catches signum, so that the test has no race."""
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        with open(f"/proc/{pid}/status", encoding="ascii") as f:
            caught = next(line for line in f if line.startswith("SigCgt"))
        if int(caught.split()[1], 16) >> (signum - 1) & 1:
            return True
        time.sleep(0.01)
    return False


def test_interrupt(suite):
    """SIGINT while blocked on an endless input: clean exit, with the summary."""
    with open(suite.path("valid_basic"), "rb") as f:
        capture = f.read()
    with subprocess.Popen([suite.binary, "-r", "-"], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
        process.stdin.write(capture)
        process.stdin.flush()  # and the pipe stays open
        suite.check("handler installed", wait_for_handler(process.pid, signal.SIGINT))
        time.sleep(0.2)  # let it consume the packets and block again
        process.send_signal(signal.SIGINT)
        held_open, process.stdin = process.stdin, None  # EOF would hide a hang
        out, err = process.communicate(timeout=30)
        held_open.close()
    suite.check("SIGINT ends cleanly", process.returncode == 0 and b"packets read" in err and
                b"pktscope:" not in err, f"{process.returncode}\n{err.decode()}")
    suite.check("SIGINT keeps the output", out.count(b"\n") == int(err.split()[0]))


def test_signal_after_close(suite):
    """A signal that lands after the capture is freed must not reach our handler.

    With the default action restored the process dies from the signal; a handler
    still installed would run on freed memory and let the process go on.
    """
    binary = os.path.join(os.path.dirname(suite.binary), "tests", "signal_after_close")
    for name, signum in (("INT", signal.SIGINT), ("TERM", signal.SIGTERM)):
        result = subprocess.run([binary, "-r", suite.path("valid_basic")], timeout=30,
                                capture_output=True, check=False,
                                env={**os.environ, "TEST_SIGNAL": name})
        suite.check(f"SIG{name} after close", result.returncode == -signum and
                    b"packets read" in result.stderr,
                    f"{result.returncode}\n{result.stderr.decode()}")


def test_live_errors(suite):
    unknown = suite.run(["-i", "nosuchif0"])
    suite.check("unknown interface", unknown.returncode == 1 and unknown.stderr != b"")
    if os.geteuid() == 0:
        return  # root has the permission whose absence is tested below
    denied = suite.run(["-i", "lo", "-c", "1"])
    suite.check("no permission: useful message", denied.returncode == 1 and
                b"setcap cap_net_raw=eip" in denied.stderr and
                os.path.realpath(suite.binary).encode() in denied.stderr, denied.stderr.decode())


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

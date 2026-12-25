#!/usr/bin/env python3
"""usage: bench.py BINARY CAPTURE

Median of 5 runs per view, with the output sent to /dev/null."""

import resource
import statistics
import subprocess
import sys
import time

VIEWS = [[], ["--json"], ["--dns"], ["--flows"], ["--detect"]]


def main(argv):
    if len(argv) != 3:
        sys.stderr.write(__doc__)
        return 2
    for view in VIEWS:
        times = []
        for _ in range(5):
            start = time.perf_counter()
            result = subprocess.run([argv[1], "-r", argv[2], *view], check=True,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            times.append(time.perf_counter() - start)
        summary = result.stderr.splitlines()[-1]
        packets = int(summary.split()[0])
        median = statistics.median(times)
        print(f"{' '.join(view) or '(packets)':<10} {median:6.3f} s  "
              f"{packets / median / 1e6:6.2f} M packets/s")
    peak = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    print(f"peak memory of the worst view: {peak / 1024:.1f} MiB")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

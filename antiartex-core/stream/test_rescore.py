#!/usr/bin/env python3
# Added by AntiArtex: test for the identity-mode / rescore change on top of a
# third-party Apache-2.0 engine. See the repository NOTICE for attribution.
"""tinybotd --rescore and --identity ip (both off by default). Set TINYBOTD to test another build."""
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_action_log import run, stamp  # noqa: E402

T0 = 1_767_200_000


def line(i, path="/wp-login.php", ip="192.0.2.10", ua="UA/1", gap=3):
    return (f'example.org {ip} - - [{stamp(T0 + gap * i)}] "GET {path} HTTP/1.1" 404 300 "-" "{ua}" '
            "rt=0.050 urt=0.050")


def main():
    with tempfile.TemporaryDirectory(prefix="core-rescore-") as d:
        tmp = Path(d)
        (tmp / "names.txt").write_text("example.org\n")
        n = 0

        def decide(lines, *extra, out=None):
            nonlocal n
            n += 1
            log, out = tmp / f"{n}.log", out or tmp / f"{n}.jsonl"
            log.write_text("\n".join(lines) + "\n")
            r = run(tmp, log, out, extra)
            assert r.returncode == 0, r.stderr
            return [json.loads(x) for x in out.read_text().splitlines()], r.stderr

        same = [line(i, f"/p{i}") for i in range(17)]
        rotating = [line(i, f"/p{i}", ua=f"UA/{i}") for i in range(17)]

        assert len(decide(same)[0]) == 1
        got = decide(same, "--rescore")[0]
        assert [(g["k"], g["start"], g["time"]) for g in got] == [
            (5, T0 + 15 * j, T0 + 15 * j + 12) for j in range(3)], got
        assert len({g["session"] for g in got}) == 1
        print("1. --rescore: 17 requests give 3 decisions, each over its own 5 requests")

        # a quiet start followed by an attack: only the second decision can see the attack
        late = [line(i, "/", ua="Mozilla/5.0").replace(" 404 ", " 200 ") for i in range(5)]
        late += [line(5 + i, p, ua="Mozilla/5.0") for i, p in enumerate(
            ("/.env", "/.git/config", "/wp-config.php.bak", "/phpmyadmin/", "/backup.sql"))]
        got = decide(late, "--rescore")[0]
        assert len(got) == 2 and got[1]["level"] == "flag" and got[0]["score"] < got[1]["score"], got
        print("2. --rescore: an attack after a quiet start is flagged")

        assert decide(rotating)[0] == [] and decide(rotating, "--rescore")[0] == []
        assert len(decide(rotating, "--identity", "ip")[0]) == 1
        assert len(decide(rotating, "--identity", "ip", "--rescore")[0]) == 3
        assert len(decide([line(i, ua="-") for i in range(5)], "--identity", "ip")[0]) == 1
        two = [line(i, ip=f"192.0.2.{10 + i % 2}", ua="same") for i in range(8)]
        assert decide(two, "--identity", "ip")[0] == []
        print("3. --identity ip: rotating or missing user agents are one session, two IPs stay two")

        # stop in the middle of the second prefix, reload the state, continue
        opts = ("--rescore", "--identity", "ip", "--state", str(tmp / "state"))
        out = tmp / "resumed.jsonl"
        decide(rotating[:8], *opts, out=out)
        resumed = decide(rotating[8:], *opts, out=out)[0]
        whole = decide(rotating, "--rescore", "--identity", "ip")[0]
        key = [(g["start"], g["time"], g["score"], g["session"]) for g in whole]
        assert [(g["start"], g["time"], g["score"], g["session"]) for g in resumed] == key, (resumed, whole)
        assert "cannot use state" in decide(same, "--state", str(tmp / "state"))[1]
        print("4. state: resumes in the middle of a prefix; a state made with other options is refused")
    print("ALL RESCORE CHECKS PASSED")


if __name__ == "__main__":
    main()

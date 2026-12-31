import subprocess
from pathlib import Path

import pytest

from antiartex.logmodel import parse_combined

LAB = Path(__file__).resolve().parents[1] / "lab"


def test_proxy_log_format():
    """Every line of the committed sample parses with the combined parser."""
    lines = (LAB / "logs" / "sample.log").read_text().splitlines()
    assert lines, "sample log is empty"
    for line in lines:
        r = parse_combined(line)
        assert r is not None, line
        assert r.status in range(100, 600)
        assert r.path.startswith("/")


@pytest.mark.docker
def test_lab_up_writes_log():
    sh = str(LAB / "lab.sh")
    subprocess.run([sh, "up"], check=True, timeout=300)
    try:
        out = subprocess.run([sh, "smoke"], check=True, capture_output=True,
                             text=True, timeout=60).stdout
        assert parse_combined(out.strip()) is not None
    finally:
        subprocess.run([sh, "down"], check=True, timeout=120)

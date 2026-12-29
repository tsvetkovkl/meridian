"""MTU diagnostic parser and evidence classification (no network access)."""

from __future__ import annotations

import subprocess

import pytest

from scripts.diagnose_mtu import PACKET_SIZES, main, parse_probes, verdict


def _output(replies: list[int], *, too_big: bool = False) -> str:
    blocks = ["@@ route\n198.51.100.20 dev eth0 src 198.51.100.10 cache"]
    for size, count in zip(PACKET_SIZES, replies, strict=True):
        detail = "ping: local error: message too long, mtu=1400\n" if too_big and count == 0 else ""
        blocks.append(
            f"@@ probe {size}\n{detail}3 packets transmitted, {count} received, 0% packet loss\n"
            f"@@ status {0 if count else 1}"
        )
    blocks.append("@@ done")
    return "\n".join(blocks) + "\n"


@pytest.mark.parametrize(
    ("replies", "too_big", "expected"),
    [
        ([3, 3, 3, 3, 3, 3, 3, 3], False, "PASS:"),
        ([0, 0, 0, 0, 0, 0, 0, 0], False, "INCONCLUSIVE:"),
        ([3, 3, 3, 3, 0, 0, 0, 3], False, "POSSIBLE SIZE-DEPENDENT LOSS:"),
        ([3, 3, 3, 3, 0, 0, 0, 3], True, "SIZE LIMIT REPORTED:"),
        ([3, 3, 0, 3, 3, 3, 3, 3], False, "MIXED:"),
        ([3, 3, 3, 3, 0, 0, 0, 0], False, "INCONCLUSIVE:"),
    ],
)
def test_diagnosis_distinguishes_size_loss_from_unavailable_icmp(
    replies: list[int], too_big: bool, expected: str
) -> None:
    assert verdict(parse_probes(_output(replies, too_big=too_big))).startswith(expected)


def test_missing_measurement_does_not_become_size_loss() -> None:
    output = _output([3, 3, 3, 3, 0, 0, 0, 3]).replace(
        "3 packets transmitted, 0 received, 0% packet loss", "ping: Operation not permitted", 1
    )
    assert verdict(parse_probes(output)).startswith("INCONCLUSIVE:")


def test_incomplete_remote_report_is_rejected() -> None:
    with pytest.raises(ValueError, match="incomplete"):
        parse_probes(_output([3] * 8).removesuffix("@@ done\n"))


def test_ssh_failure_is_inconclusive(monkeypatch, capsys) -> None:
    def run(argv, **kwargs):
        assert argv[0] == "ssh" and argv[-2] == "root@198.51.100.10"
        assert kwargs["timeout"] == 65 and kwargs["check"] is False
        assert "StrictHostKeyChecking=yes" in argv
        assert "route replace" not in kwargs["input"]
        return subprocess.CompletedProcess(argv, 255, stdout="", stderr="lost connection")

    monkeypatch.setattr(subprocess, "run", run)
    assert main(["root@198.51.100.10", "198.51.100.20"]) == 2
    assert "INCONCLUSIVE" in capsys.readouterr().err


def test_ssh_probe_limits_transmitted_packets_even_on_loss(monkeypatch, capsys) -> None:
    def run(argv, **kwargs):
        command = next(line.strip() for line in kwargs["input"].splitlines() if line.strip().startswith("ping "))
        assert "-c 3" in command and "-W 1" in command
        assert "-w" not in command.split()
        return subprocess.CompletedProcess(
            argv, 0, stdout=_output([3, 3, 3, 3, 3, 0, 0, 3]), stderr=""
        )

    monkeypatch.setattr(subprocess, "run", run)
    assert main(["root@198.51.100.10", "198.51.100.20"]) == 0
    assert "POSSIBLE SIZE-DEPENDENT LOSS:" in capsys.readouterr().out

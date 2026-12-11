import subprocess

import pytest

from app.discovery.amass_client import fetch_amass
from app.discovery.crtsh_client import SourceError


class FakeRunner:
    def __init__(self, returncode=0, stdout="", stderr="", raises=None):
        self.calls = []
        self.returncode, self.stdout, self.stderr, self.raises = returncode, stdout, stderr, raises

    def __call__(self, cmd, **kwargs):
        self.calls.append((cmd, kwargs))
        if self.raises and cmd[1] == "run":  # l'appel "docker kill" réussit toujours
            raise self.raises
        return subprocess.CompletedProcess(cmd, self.returncode, self.stdout, self.stderr)


def test_success_returns_stdout():
    runner = FakeRunner(stdout="www.example.com (FQDN) --> a_record --> 1.2.3.4 (IPAddress)\n")
    assert "a_record" in fetch_amass("example.com", runner=runner)


def test_command_is_passive_only_and_has_a_timeout():
    runner = FakeRunner()
    fetch_amass("Example.com.", timeout_minutes=3, runner=runner)
    cmd, kwargs = runner.calls[0]
    assert cmd[:3] == ["docker", "run", "--rm"]
    assert "enum" in cmd and "example.com" in cmd
    assert cmd[cmd.index("-timeout") + 1] == "3"
    for forbidden in ("-active", "-brute", "-alts"):
        assert forbidden not in cmd
    assert kwargs["timeout"] == 5 * 60


@pytest.mark.parametrize("bad", [
    "", "-d", "--help", "example", "exa mple.com", "example.com; calc", "a.com\nb.com", "-x.example.com",
])
def test_invalid_domain_is_rejected_before_any_command(bad):
    runner = FakeRunner()
    with pytest.raises(SourceError):
        fetch_amass(bad, runner=runner)
    assert runner.calls == []


def test_invalid_image_name_is_rejected():
    with pytest.raises(SourceError):
        fetch_amass("example.com", image="--privileged", runner=FakeRunner())


def test_docker_not_installed():
    with pytest.raises(SourceError, match="Docker introuvable"):
        fetch_amass("example.com", runner=FakeRunner(raises=FileNotFoundError()))


def test_nonzero_exit_reports_stderr():
    runner = FakeRunner(returncode=1, stderr="error during connect: docker daemon is not running")
    with pytest.raises(SourceError, match="daemon"):
        fetch_amass("example.com", runner=runner)


def test_timeout_kills_the_container():
    runner = FakeRunner(raises=subprocess.TimeoutExpired(cmd="docker", timeout=1))
    with pytest.raises(SourceError, match="délai"):
        fetch_amass("example.com", runner=runner)
    run_cmd = runner.calls[0][0]
    kill_cmd = runner.calls[1][0]
    assert kill_cmd[:2] == ["docker", "kill"]
    assert kill_cmd[2] == run_cmd[run_cmd.index("--name") + 1]


def test_bad_timeout_env_falls_back_to_default(monkeypatch):
    monkeypatch.setenv("AMASS_TIMEOUT_MINUTES", "beaucoup")
    runner = FakeRunner()
    fetch_amass("example.com", runner=runner)
    cmd = runner.calls[0][0]
    assert cmd[cmd.index("-timeout") + 1] == "5"

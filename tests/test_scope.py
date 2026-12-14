from pathlib import Path

import pytest

from scopestream.config import load_program_config
from scopestream.scope import ScopeDeniedError, validate_hostname, validate_url


@pytest.fixture
def local_program():
    return load_program_config(
        Path(__file__).parents[1] / "config" / "examples" / "local-program.yaml"
    )


def test_local_program_is_valid(local_program):
    assert local_program.id == "local-training"
    assert local_program.authorized is True


def test_out_of_scope_hostname_is_rejected(local_program):
    with pytest.raises(ScopeDeniedError, match="outside program scope"):
        validate_hostname("example.com", local_program)


def test_excluded_hostname_is_rejected(local_program):
    data = local_program.model_dump()
    data["scope"]["exclude"] = ["127.0.0.1"]
    from scopestream.config import ProgramConfig

    program = ProgramConfig.model_validate(data)
    with pytest.raises(ScopeDeniedError, match="excluded"):
        validate_hostname("127.0.0.1", program)


def test_allowed_local_url(local_program):
    assert validate_url("http://127.0.0.1:8000/status", local_program) == (
        "http",
        "127.0.0.1",
        8000,
    )


def test_invalid_port_is_rejected(local_program):
    with pytest.raises(ScopeDeniedError, match="port"):
        validate_url("http://127.0.0.1:22", local_program)

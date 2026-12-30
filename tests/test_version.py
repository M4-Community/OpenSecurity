import version


def test_version_string() -> None:
    assert version.__version__ == "1.1.0"

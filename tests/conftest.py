import pytest

from seclab import passwords


@pytest.fixture(autouse=True)
def cheap_hashing(request, monkeypatch):
    """scrypt is slow on purpose (about 0.3 s per hash at the real settings), which would make a test suite with
    many hashes crawl. Tests use a cheap setting unless they are marked `real_cost`."""
    if "real_cost" not in request.keywords:
        monkeypatch.setattr(passwords, "N", 2**10)

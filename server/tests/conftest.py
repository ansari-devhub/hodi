"""Shared pytest fixtures for fast, isolated server tests."""

import pytest


@pytest.fixture(autouse=True)
def fast_password_hasher(settings):
    """Use a fast salted hasher in tests while keeping PBKDF2 in production."""
    settings.PASSWORD_HASHERS = ["django.contrib.auth.hashers.MD5PasswordHasher"]

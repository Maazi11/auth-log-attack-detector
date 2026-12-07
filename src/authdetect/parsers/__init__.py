"""Log source parsers. Each returns a list of normalized AuthEvent objects."""
from . import linux_auth, windows_security

__all__ = ["linux_auth", "windows_security"]

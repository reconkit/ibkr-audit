"""Offline static scanner and read-only paper probe for IBKR 10.51+/10.53 and ib_async 3.0."""

from typing import Literal

__all__ = ["RULES_VERSION", "SCHEMA_VERSION", "__version__"]

__version__ = "0.1.0"
SCHEMA_VERSION: Literal["1.0"] = "1.0"
RULES_VERSION = "2026.12.1"

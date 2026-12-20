"""Prompt Guard: hybrid lexical + semantic prompt-injection middleware.

The package is deliberately thin.  :mod:`main` keeps the reusable classifier,
this package adds transport, state, authentication and the web interface.
"""

from .app import create_app

__all__ = ["create_app"]
__version__ = "2.0.0"

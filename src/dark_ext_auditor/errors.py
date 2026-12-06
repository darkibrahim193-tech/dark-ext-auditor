"""User-facing errors. These are shown as clean messages, never tracebacks."""


class AuditInputError(Exception):
    """The input cannot be audited (missing, malformed, unsafe archive...)."""

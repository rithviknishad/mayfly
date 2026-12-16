"""Errors that cross the API boundary.

Every surface (MCP, REST, portal) turns a MayflyError into the same message,
so an agent and a person see identical wording for the same problem. Messages
say what went wrong and how to fix it.
"""


class MayflyError(Exception):
    status = 400
    code = "invalid_request"

    def __init__(self, message: str, *, hint: str | None = None):
        super().__init__(message)
        self.message = message
        self.hint = hint

    def as_dict(self) -> dict:
        out = {"error": self.code, "message": self.message}
        if self.hint:
            out["hint"] = self.hint
        return out

    def __str__(self) -> str:
        return f"{self.message} {self.hint}" if self.hint else self.message


class InvalidSpec(MayflyError):
    code = "invalid_spec"


class NotFound(MayflyError):
    status = 404
    code = "not_found"


class LimitReached(MayflyError):
    status = 429
    code = "limit_reached"


class Conflict(MayflyError):
    status = 409
    code = "conflict"


class Forbidden(MayflyError):
    status = 403
    code = "forbidden"


class Unavailable(MayflyError):
    status = 503
    code = "unavailable"

"""Errors an operator can act on."""


class ItyError(Exception):
    """The command cannot be done."""


class TooEarly(ItyError):
    """A rollover step was asked for before its wait had elapsed."""

    def __init__(self, command: str, earliest: int):
        self.command = command
        self.earliest = earliest
        super().__init__(command)

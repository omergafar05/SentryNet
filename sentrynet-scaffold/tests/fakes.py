"""Stand-ins for the Anthropic client so tests never touch the network."""


class _Block:
    type = "text"

    def __init__(self, text):
        self.text = text


class _Response:
    def __init__(self, text):
        self.content = [_Block(text)]


class _Messages:
    def __init__(self, text=None, error=None):
        self._text = text
        self._error = error
        self.calls = []

    def create(self, **kwargs):
        self.calls.append(kwargs)
        if self._error:
            raise self._error
        return _Response(self._text)


class FakeClient:
    """Returns `text` for every request. `calls` records what was sent."""

    def __init__(self, text):
        self.messages = _Messages(text=text)


class FailingClient:
    def __init__(self, error=None):
        self.messages = _Messages(error=error or RuntimeError("API unavailable"))

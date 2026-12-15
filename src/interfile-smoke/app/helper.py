"""Callee boundary + sink file: backward pass starts at process(...) → sink."""


class Helper:
    def process(self, data):
        # ruleid: interfile-smoke-e2e
        sink(data)

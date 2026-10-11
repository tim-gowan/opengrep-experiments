"""Default dynamically loadable plugin."""


def run(payload: str) -> str:
    return f"echo:{payload}"

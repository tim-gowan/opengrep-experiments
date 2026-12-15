"""Forward-pass file: source and call into Helper boundary (same file for intrafile)."""

from helper import Helper


def start(user_input):
    tainted = source(user_input)
    Helper().process(tainted)

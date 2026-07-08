"""
Utility functions for terminal operations.
"""

import os
import platform

IS_WINDOWS: bool = platform.system() == "Windows"


def get_size() -> tuple[int, int]:
    size = os.get_terminal_size()
    return (size.columns, size.lines)


def get_terminal_size(fallback: tuple[int, int] = (80, 24)) -> tuple[int, int]:
    """
    Get terminal size with a fallback option.

    Args:
        fallback: Tuple[int, int] - Fallback size (columns, rows)

    Returns:
        Tuple[int, int]: (columns, rows) of the terminal
    """
    try:
        return get_size()
    except OSError:
        return fallback

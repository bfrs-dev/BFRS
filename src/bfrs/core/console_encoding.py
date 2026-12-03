"""Keep diagnostic console output from aborting a forensic operation."""
import sys


def configure_console_errors():
    """Preserve the console's encoding; escape only unrepresentable text.

    Call at process entry, not inside reusable scanner threads. Windowed
    executables may have no console and test streams need not be reconfigurable.
    Report files and structured application events retain their own encoding.
    """
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            reconfigure(errors="backslashreplace")
